#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the probe, run it on the connected Android device over adb, and save the report.
#
#   ./run.sh                 # adb shell context
# Needs: clang, lld, adb, a device with USB debugging enabled.
set -euo pipefail
cd "$(dirname "$0")"

make -s all
DIR=/data/local/tmp/m0-probe
adb shell "mkdir -p $DIR"
adb push build/probe build/hello-armv7 "$DIR/" >/dev/null
adb shell "chmod 755 $DIR/probe $DIR/hello-armv7"

model=$(adb shell getprop ro.product.model | tr -d '\r')
out="results/${model// /_}.txt"
mkdir -p results
{
  echo "device.model=$model"
  echo "device.soc=$(adb shell getprop ro.soc.model | tr -d '\r')"
  echo "android.release=$(adb shell getprop ro.build.version.release | tr -d '\r')"
  echo "android.sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
  echo "android.phantom_limit=$(adb shell device_config get activity_manager max_phantom_processes 2>/dev/null | tr -d '\r')"
  echo "android.phantom_monitor=$(adb shell settings get global settings_enable_monitor_phantom_procs 2>/dev/null | tr -d '\r')"
  adb shell "$DIR/probe $DIR/hello-armv7" | tr -d '\r'
} | tee "$out"
echo "saved: spikes/m0-probe/$out" >&2
