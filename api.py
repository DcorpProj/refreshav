import hashlib
import glob
import os
from rich.console import Console

c = Console()

def load_signatures(signatures_file = "signatures.txt"):
    signatures = []
    try:
        with open(signatures_file, "r") as f:
            for line in f:
                line = line.strip()
                if line and ":" in line:
                    parts = line.split(":", 1)
                    signatures.append({
                        "hash": parts[0].strip(),
                        "type": parts[1].strip() if len(parts) > 1 else "Unknown"
                    })
                else:
                    signatures.append({
                        "hash": line,
                        "type": "Unknown"
                    })
    except FileNotFoundError:
        c.print("[bold red]Signatures not found!")
    return signatures

def calculate_md5(data):
    if isinstance(data, str):
        data = data.encode()
    md5 = hashlib.md5()
    md5.update(data)
    return md5.hexdigest()

def calculate_file_md5(file_path):
    md5 = hashlib.md5()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5.update(chunk)
        return md5.hexdigest()
    except Exception as e:
        c.print(f"[bold red]Error while reading {file_path}: {e}")
        return None

def scan_string(to_scan, signatures):
    hash_result = calculate_md5(to_scan)
    c.print(f"[bold blue]String hash: {hash_result}")
    
    for signature in signatures:
        if signature["hash"] == hash_result:
            return "malware", signature["type"]
    return "clean", None

def scan_dir(signatures, to_scan = "./", verbose=False):
    results = []
    dir = glob.glob(f"{to_scan}/**/*", recursive=True, include_hidden=True)
    c.print(f"[bold blue]{len(dir)} objects in directory.")
    for file_path in dir:
        if not os.path.isfile(file_path):
            continue
        if verbose:
            c.print(f"[bold]calculating hash for {file_path}")
        file_hash = calculate_file_md5(file_path)
        if file_hash is None:
            continue
            
        for signature in signatures:
            if verbose:
                c.print(f"[bold blue]{file_path} - checking for {signature['type']}")
            if signature["hash"] == file_hash:
                results.append({
                    "file": file_path,
                    "type": "malware",
                    "name": signature["type"],
                    "hash": file_hash,
                    "size": os.path.getsize(file_path)
                })
                c.print(f"[bold red]{file_path} - {signature['type']}")
                break
    
    return results