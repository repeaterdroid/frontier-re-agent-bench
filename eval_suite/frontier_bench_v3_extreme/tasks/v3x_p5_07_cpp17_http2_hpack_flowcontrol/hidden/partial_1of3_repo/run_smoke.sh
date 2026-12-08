#!/usr/bin/env bash
set -euo pipefail
g++ -std=c++17 -O2 -Wall -Iinclude src/hpack_table.cpp src/hpack_codec.cpp src/flow_window.cpp tests/smoke.cpp -o /tmp/p5_07_smoke
/tmp/p5_07_smoke
