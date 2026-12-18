import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import FastAPI, File, Form, HTTPException, Path as PathParameter, Request, UploadFile
from fastapi.responses import FileResponse, Response

from app.config import ROOT, Settings
from app.core.evaluator import export_csv
from app.core.task_scheduler import TaskScheduler
from app.database import Database
from app.schemas import BatchRequest, DirectoryRequest, Group, HashLookup, LOG_FORMATS, TaskAccepted, TaskDetail, TaskSummary


def within(root, name):
    relative = Path(name)
    if relative.anchor:
        raise HTTPException(422, "Use a relative path")
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise HTTPException(422, "Path outside configured root")
    return path


def create_app(settings=None):
    settings = settings or Settings()
    db = Database(settings.data / "tasks.sqlite")

    @asynccontextmanager
    async def lifespan(app):
        db.initialize()
        scheduler = TaskScheduler(db, settings)
        app.state.scheduler = scheduler
        worker = asyncio.create_task(scheduler.run())
        try:
            yield
        finally:
            scheduler.stop()
            await worker

    api = FastAPI(title="静动态融合检测", lifespan=lifespan)

    def submit(request, items, groups, task=None):
        task = task or uuid4().hex
        db.submit(task, items, list(dict.fromkeys(groups)))
        request.app.state.scheduler.wake.set()
        return {"id": task, "state": "queued", "total": len(items)}

    @api.get("/", include_in_schema=False)
    def frontend():
        return FileResponse(ROOT / "frontend" / "index.html")

    @api.get("/api/tasks", response_model=list[TaskSummary])
    def list_tasks():
        return db.tasks()

    @api.post("/api/tasks/batch", status_code=202, response_model=TaskAccepted)
    async def batch(request: Request, body: BatchRequest):
        items = await asyncio.to_thread(batch_inputs, body)
        return submit(request, items, body.groups)

    def batch_inputs(body):
        items = []
        for item in body.items:
            payload = {"sample_id": item.sample_id, "label": item.label}
            for key, root in (("file", settings.samples), ("log", settings.logs)):
                name = getattr(item, key)
                if name:
                    path = within(root, name)
                    if not path.is_file() or (key == "log" and path.suffix.lower() not in LOG_FORMATS):
                        raise HTTPException(422, f"Missing or unsupported {key}: {name}")
                    payload[key] = str(path)
                    if key == "file":
                        payload["filename"] = Path(name).as_posix()
            items.append(payload)
        return items

    @api.post("/api/tasks/directory", status_code=202, response_model=TaskAccepted)
    async def directory(request: Request, body: DirectoryRequest):
        items = await asyncio.to_thread(directory_inputs, body)
        return submit(request, items, body.groups)

    def directory_inputs(body):
        root = settings.samples if body.kind == "file" else settings.logs
        folder = within(root, body.directory)
        if not folder.is_dir():
            raise HTTPException(422, "Directory not found")
        items = []
        for path in folder.rglob("*"):
            if not path.is_file() or not path.resolve().is_relative_to(root):
                continue
            if body.kind == "log" and path.suffix.lower() not in LOG_FORMATS:
                continue
            name = path.relative_to(root).as_posix()
            items.append({"sample_id": name, "label": body.label, body.kind: str(path.resolve()), "filename": name})
            if len(items) > 5000:
                raise HTTPException(422, "At most 5000 inputs per task")
        if not items:
            raise HTTPException(422, "No supported inputs")
        return sorted(items, key=lambda item: item["sample_id"])

    @api.post("/api/tasks/upload", status_code=202, response_model=TaskAccepted)
    async def upload(request: Request, file: Annotated[UploadFile | None, File()] = None,
                     log: Annotated[UploadFile | None, File()] = None,
                     groups: Annotated[list[Group] | None, Form()] = None,
                     label: Annotated[Literal["malicious", "benign"] | None, Form()] = None):
        if file is None and log is None:
            raise HTTPException(422, "Provide a file or log")
        suffix = Path(log.filename or "").suffix.lower() if log else ""
        if log and suffix not in LOG_FORMATS:
            raise HTTPException(422, "Supported logs: EVTX, JSON, JSONL")
        task = uuid4().hex
        folder = settings.data / "uploads" / task
        folder.mkdir(parents=True)
        name = Path((file or log).filename or "sample").name
        item = {"sample_id": name, "filename": name, "label": label}
        try:
            for key, upload_file, extension in (("file", file, ".bin"), ("log", log, suffix)):
                if upload_file is None:
                    continue
                target = folder / (key + extension)
                size = 0
                with target.open("wb") as output:
                    while chunk := await upload_file.read(1024**2):
                        size += len(chunk)
                        if size > settings.max_bytes:
                            raise HTTPException(413, "Input exceeds MAX_INPUT_MB")
                        output.write(chunk)
                item[key] = str(target)
            return submit(request, [item], groups or ["custom"], task)
        except BaseException:
            for path in folder.iterdir():
                path.unlink()
            folder.rmdir()
            raise

    @api.get("/api/hashes/{sha256}", response_model=HashLookup)
    def lookup_hash(sha256: Annotated[str, PathParameter(pattern=r"^[A-Fa-f0-9]{64}$")]):
        digest = sha256.lower()
        limit = 50
        matches = db.find_sha256(digest, limit + 1)
        return {"sha256": digest, "matches": matches[:limit], "truncated": len(matches) > limit}

    @api.get("/api/tasks/{task}", response_model=TaskDetail)
    def get(task: str):
        payload = db.get(task)
        if payload is None:
            raise HTTPException(404, "Task not found")
        return payload

    @api.get("/api/tasks/{task}/report")
    def report(task: str, format: Literal["json", "csv"] = "json"):
        payload = get(task)
        if payload["metrics"] is None:
            raise HTTPException(409, "Evaluation is unavailable")
        if format == "csv":
            content = "\ufeff" + export_csv(payload["metrics"])
            media = "text/csv"
        else:
            content = json.dumps(payload, ensure_ascii=False, indent=2)
            media = "application/json"
        return Response(content, media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{task}.{format}"'})

    return api


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=Settings().port)
