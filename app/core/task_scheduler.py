import asyncio
import json
from pathlib import Path

from app.core.evaluator import evaluate
from app.core.rule_manager import RuleManager
from app.engines.sigma_engine import SigmaBehaviorEngine
from app.engines.yara_engine import YaraStaticEngine
from app.schemas import SampleResult


class TaskScheduler:
    def __init__(self, database, settings):
        self.db = database
        self.settings = settings
        self.manager = RuleManager(settings.rules)
        self.wake = asyncio.Event()
        self.stopping = False

    async def run(self):
        while not self.stopping:
            self.wake.clear()
            row = await asyncio.to_thread(self.db.claim)
            if row:
                await asyncio.to_thread(self.process, row["id"], json.loads(row["request"]))
            else:
                await self.wake.wait()

    def stop(self):
        self.stopping = True
        self.wake.set()

    def process(self, task, request):
        try:
            items, groups = request["items"], request["groups"]
            kinds = [kind for key, kind in (("file", "yara"), ("log", "sigma")) if any(key in item for item in items)]
            packs, report = self.manager.prepare(groups, kinds)
            self.db.save_rules(task, report)
            engines = {"file": YaraStaticEngine(packs["yara"]), "log": SigmaBehaviorEngine(packs["sigma"])}
            results = []
            for index, item in enumerate(items):
                result = self.scan(item, groups, engines, report)
                self.db.record(task, index, result)
                results.append(result)
            self.db.finish(task, "completed", report=evaluate(results))
        except Exception as error:
            self.db.finish(task, "failed", str(error))

    def scan(self, item, groups, engines, report):
        results = {}
        errors = {}
        for key, kind in (("file", "yara"), ("log", "sigma")):
            if key not in item:
                continue
            missing = [group for group in groups if not report[f"{group}.{kind}"]["loaded"]]
            if missing:
                errors[key] = f"No {kind} rules loaded for {', '.join(missing)}"
            if len(missing) == len(groups):
                continue
            try:
                path = Path(item[key])
                if key == "file":
                    results[key] = engines[key].scan(path, item["filename"], self.settings.max_bytes)
                else:
                    behavior = engines[key].scan(path, self.settings.max_bytes)
                    results[key] = behavior
                    if behavior["query_errors"] or set(groups) - set(behavior["applicable_groups"]):
                        errors[key] = "Sigma query failures or no applicable rule in a selected group"
            except Exception as error:
                errors[key] = str(error)
        positive = any(result["hits"] for result in results.values())
        detected = True if positive else None if errors else False
        return SampleResult(sample_id=item["sample_id"], label=item.get("label"),
                            detected=detected, static=results.get("file"), behavior=results.get("log"),
                            errors=errors, partial=bool(errors)).model_dump()
