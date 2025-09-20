import api
import argparse
from rich.rule import Rule
from rich.console import Console
from rich.table import Table
import os

c = Console()
c.print(Rule("RefreshAV", style="bold blue"))
parser = argparse.ArgumentParser(prog="RefreshAV", add_help=False)
parser.add_argument("--signatures", default="~/refreshav/signatures.txt")
parser.add_argument("-dir", "--directory", default="./")
parser.add_argument("-h", "--help", action="store_true")
args = parser.parse_args()

if args.help:
    t = Table()
    t.add_column("[bold red]Command")
    t.add_column("[bold green]Description")
    t.add_column("[bold blue]Default")
    t.add_row("-dir, --directory", "Directory for scan", "./")
    t.add_row("--signatures", "Signatures file", "~/refreshav/signatures.txt")
    t.add_row("-h, --help", "Show this message and exit")
    c.print(t)
    exit(0)
sigs = api.load_signatures(os.path.expanduser(args.signatures))
c.print(f"[bold green][*] Loaded signatures: {len(sigs)}")

dir_results = api.scan_dir(sigs, args.directory)
c.print(f"[bold red][!] Malware in directory: {len(dir_results)}")
t = Table(title="Results")
t.add_column("[bold blue]File")
t.add_column("[bold red]Type")
t.add_column("[bold yellow]Size")
t.add_column("[bold cyan]Hash", justify="right")
for result in dir_results:
    t.add_row(f"[bold blue]{result['file']}", f"[bold red]{result['name']}", f"[bold yellow]{result['size']}", f"[bold cyan]{result['hash']}")
c.print(t)