"""Content-based file type identification for extensionless malware samples."""

from dataclasses import dataclass
from pathlib import Path
import re
import zipfile
from io import BytesIO

import pefile


@dataclass(frozen=True)
class FileType:
    name: str
    media_type: str
    confidence: float
    evidence: str

    def as_dict(self):
        return {
            "name": self.name,
            "media_type": self.media_type,
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


def _text(data):
    sample = data[:65536]
    if b"\x00" in sample:
        return None
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            return sample.decode(encoding)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return None


def _zip_type(data):
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            names = set(archive.namelist())
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile):
        return None
    if "[Content_Types].xml" in names:
        if any(name.startswith("word/") for name in names):
            return FileType("Word document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", 0.99, "ZIP package contains word/ and [Content_Types].xml")
        if any(name.startswith("xl/") for name in names):
            return FileType("Excel workbook", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", 0.99, "ZIP package contains xl/ and [Content_Types].xml")
        if any(name.startswith("ppt/") for name in names):
            return FileType("PowerPoint document", "application/vnd.openxmlformats-officedocument.presentationml.presentation", 0.99, "ZIP package contains ppt/ and [Content_Types].xml")
        return FileType("OOXML document", "application/vnd.openxmlformats-officedocument", 0.97, "ZIP package contains [Content_Types].xml")
    if "mimetype" in names:
        return FileType("EPUB or container", "application/zip", 0.8, "ZIP package contains mimetype")
    return FileType("ZIP archive", "application/zip", 0.99, "ZIP local-file header")


def identify_file(data: bytes, filename: str | None = None) -> FileType:
    if not data:
        return FileType("Empty file", "application/x-empty", 1.0, "zero-byte input")

    if data.startswith(b"MZ"):
        try:
            image = pefile.PE(data=data, fast_load=True)
            image.close()
            return FileType("PE executable", "application/vnd.microsoft.portable-executable", 1.0, "MZ header and valid PE structure")
        except (pefile.PEFormatError, ValueError, OSError):
            return FileType("DOS or malformed PE", "application/x-dosexec", 0.7, "MZ header without a valid PE structure")
    if data.startswith(b"%PDF-") or (b"%PDF-" in data[:1024] and data[:5] != b"%PDF-"):
        return FileType("PDF document", "application/pdf", 0.99, "PDF header within the first 1024 bytes")
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        return _zip_type(data) or FileType("ZIP archive", "application/zip", 0.95, "ZIP signature")
    if data.startswith(bytes.fromhex("D0CF11E0A1B11AE1")):
        return FileType("OLE compound document", "application/x-ole-storage", 1.0, "OLE compound-file signature")
    if data.startswith(b"\x7fELF"):
        return FileType("ELF executable", "application/x-elf", 1.0, "ELF magic")
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return FileType("Mach-O executable", "application/x-mach-binary", 1.0, "Mach-O or universal-binary magic")
    if data.startswith(b"{\\rtf") or data.startswith(b"{\\RTF"):
        return FileType("Rich Text Format", "application/rtf", 0.99, "RTF document header")
    if data.startswith(b"\x1f\x8b"):
        return FileType("GZIP archive", "application/gzip", 0.99, "GZIP magic")

    text = _text(data)
    if text is not None:
        sample = text.lstrip("\ufeff \t\r\n")
        lowered = sample[:32768].lower()
        if re.match(r"(?is)<!doctype\s+html\b|<html(?:\s|>)", sample):
            return FileType("HTML document", "text/html", 0.99, "HTML doctype or root element")
        if re.match(r"(?is)<\?xml\b", sample) or re.match(r"(?is)<[a-z_][\w:.-]*(?:\s[^<>]*)?>.*</[a-z_][\w:.-]*\s*>", sample[:8192]):
            return FileType("XML document", "application/xml", 0.93, "XML declaration or paired markup root")
        if re.search(r"(?im)^\s*(?:#requires\b|param\s*\(|function\s+[a-z_][\w-]*\s*\{|(?:\$[a-z_][\w:]*\s*=)|(?:invoke-expression|downloadstring|start-bitstransfer)\b)", sample):
            return FileType("PowerShell script", "text/x-powershell", 0.96, "PowerShell syntax or cmdlet structure")
        if re.search(r"(?im)^\s*(?:@echo\s+off\b|(?:powershell|cmd|certutil|mshta|rundll32)\s)", sample):
            return FileType("Batch script", "text/x-batch", 0.94, "Batch header or command structure")
        if re.search(r"(?i)\b(?:CreateObject|WScript\.|VBScript|On Error Resume Next|Dim\s+\w+)\b", sample) and re.search(r"(?i)\b(?:CreateObject|WScript\.|VBScript)\b", sample):
            return FileType("VBScript", "text/vbscript", 0.9, "VBScript or Windows Script Host syntax")
        if re.search(r"(?i)<script\b|<iframe\b|window\.location|document\.location", sample):
            return FileType("HTML or JavaScript", "text/html", 0.88, "HTML/JavaScript markup or navigation syntax")
        if re.search(r"(?i)\b(?:function\s*\(|eval\s*\(|document\.createElement|fetch\s*\()", sample):
            return FileType("JavaScript source", "text/javascript", 0.88, "JavaScript syntax")
        if lowered.startswith("{") or lowered.startswith("["):
            return FileType("JSON or text", "application/json", 0.7, "text begins with JSON container syntax")
        extension = Path(filename or "").suffix.lower()
        if extension in {".ps1", ".psm1", ".psd1"}:
            return FileType("PowerShell script", "text/x-powershell", 0.65, "text content with PowerShell extension hint")
        if extension in {".vbs", ".vbe", ".wsf"}:
            return FileType("VBScript or Windows Script", "text/vbscript", 0.65, "text content with Windows Script extension hint")
        if extension in {".bat", ".cmd"}:
            return FileType("Batch script", "text/x-batch", 0.65, "text content with batch extension hint")
        if extension in {".js", ".jse", ".mjs"}:
            return FileType("JavaScript source", "text/javascript", 0.65, "text content with JavaScript extension hint")
        return FileType("Text file", "text/plain", 0.8, "valid text encoding without a more specific structure")

    return FileType("Unknown binary", "application/octet-stream", 0.5, "no recognized content signature or text encoding")
