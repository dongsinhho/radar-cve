#!/usr/bin/env python3
"""Render public package license metadata without local paths or credentials."""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    packages = json.load(source)["packages"]
print("Third-party package license inventory (all locked targets)")
print("Corresponding package sources and their included license files are in vendor/.")
print("Some upstream packages may omit license texts; review before distribution.")
print("License expressions are upstream metadata; consult each package for notices.")
for package in sorted(packages, key=lambda p: (p["name"], p["version"])):
    if package["source"] is None:
        continue
    license_name = package.get("license") or "See license file in package source"
    print(f"{package['name']} {package['version']}: {license_name}")
