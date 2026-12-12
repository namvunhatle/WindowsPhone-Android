#!/usr/bin/env bash
# Download the Lumia 950 (RM-1104) W10M 10586 FFU into firmware/ (git-ignored). Works on macOS/Linux.
set -euo pipefail
name="RM1104_1078.0053.10586.13169.13842.034EA5_retail_prod_signed.ffu"
url="https://archive.org/download/W10M_FFUs/Microsoft/Lumia%20950%20(RM-1104%20059X4S9%20000-88)/$name"
mkdir -p firmware
curl -L -C - -o "firmware/$name" "$url"
ls -l "firmware/$name"   # expect ~2.8 GB
shasum -a 256 "firmware/$name"
