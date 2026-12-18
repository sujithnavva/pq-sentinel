"""CLI: python3 -m collectors.tier1 <aws|azure|gcp|repo|github|import> ...

Credentials come from env / managed identity / instance role only.
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from . import PARSERS, collect_aws, collect_azure, collect_gcp, collect_github_repo, collect_repo_path

def main(argv=None):
    p = argparse.ArgumentParser(prog="collectors.tier1")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("aws"); a.add_argument("--region")
    z = sub.add_parser("azure"); z.add_argument("--vault-url", action="append", default=[])
    g = sub.add_parser("gcp"); g.add_argument("--project"); g.add_argument("--location", default="global")
    r = sub.add_parser("repo"); r.add_argument("path")
    gh = sub.add_parser("github"); gh.add_argument("repo", help="owner/repo")
    im = sub.add_parser("import"); im.add_argument("format", choices=sorted(PARSERS)); im.add_argument("file")
    args = p.parse_args(argv)
    if args.cmd == "aws": out = collect_aws(region=args.region)
    elif args.cmd == "azure": out = collect_azure(vault_urls=args.vault_url or None)
    elif args.cmd == "gcp": out = collect_gcp(project=args.project, location=args.location)
    elif args.cmd == "repo": out = collect_repo_path(args.path)
    elif args.cmd == "github": out = collect_github_repo(args.repo)
    else: out = PARSERS[args.format](Path(args.file).read_bytes())
    print(json.dumps({"provider": out["provider"], "asset_count": out["asset_count"],
                      "errors": out["errors"],
                      "assets": [a.to_dict() for a in out["assets"]]}, indent=2, default=str))
    return 1 if out["errors"] and not out["assets"] else 0

if __name__ == "__main__":
    sys.exit(main())
