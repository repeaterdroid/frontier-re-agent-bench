#!/usr/bin/env bash
set -euo pipefail
g++ -std=c++17 -O2 -Wall -Iinclude src/snapshot.cpp src/siread_locks.cpp src/wait_graph.cpp src/txn_mgr.cpp tests/smoke.cpp -o /tmp/p5_05_smoke
/tmp/p5_05_smoke
