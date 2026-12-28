#!/usr/bin/env bash
cd "$(dirname "$0")"
PORT="${PORT:-18099}"
UNIDBG_LIB="${UNIDBG_LIB:-../unidbg_lib/*}"
exec java -Dfile.encoding=UTF-8 -cp "classes:${UNIDBG_LIB}" SgServer
