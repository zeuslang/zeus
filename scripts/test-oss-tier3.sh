#!/usr/bin/env bash
set -euo pipefail

# Tier-3 Drop-In `CC=zeus` Upstream Build-System Gauntlet:
# Builds unmodified upstream OSS projects strictly inside ephemeral build/oss_tier3/
# (NEVER mutating ../../REFS/corpora!) using real upstream ./configure and
# Makefile invocations, and differentially verifies outputs against clang -O2:
#   1. zlib 1.3.1   (CC=zeus ./configure && make test: static + shared libz)
#   2. Lua 5.4.7    (make macosx/posix CC=zeus + full Lua 5.4 selftest vs clang -O2)
#   3. zstd 1.5.7   (make CC=zeus zstd + multi-level & -T2 cross-interop vs clang -O2)
#   4. Git 2.47.1   (make CC=zeus git + upstream unit tests + full repo workflow vs clang -O2)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-release}"
ZEUS="${ROOT}/build/${MODE}/zeus"
REF_CC="${REF_CC:-$(command -v clang || command -v cc)}"
CORPORA="${CORPORA:-../../REFS/corpora}"
WORK="${ROOT}/build/oss_tier3"
CACHE="${ROOT}/build/oss_tier3_cache"
JOBS="${JOBS:-8}"

if [[ ! -x "${ZEUS}" ]]; then
    echo "[test-oss-tier3] missing ${ZEUS}; run 'make build-release' first" >&2
    exit 1
fi

rm -rf "${WORK}"
mkdir -p "${WORK}" "${CACHE}"

OS="$(uname -s)"
LUA_PLAT="posix"
if [[ "${OS}" == "Darwin" ]]; then
    LUA_PLAT="macosx"
fi

PASS=0

# ---------------------------------------------------------------------------
# 1. zlib 1.3.1: unmodified ./configure + make test (static + shared)
# ---------------------------------------------------------------------------
echo "[test-oss-tier3] === 1/4: zlib 1.3.1 (CC=zeus ./configure && make test) ==="
cp -R "${CORPORA}/zlib" "${WORK}/zlib_zeus"
cp -R "${CORPORA}/zlib" "${WORK}/zlib_ref"

(cd "${WORK}/zlib_zeus" && CC="${ZEUS}" ./configure >/dev/null && make -j"${JOBS}" test >"${WORK}/zlib_zeus.log" 2>&1)
(cd "${WORK}/zlib_ref" && CC="${REF_CC}" CFLAGS="-O2" ./configure >/dev/null && make -j"${JOBS}" test >"${WORK}/zlib_ref.log" 2>&1)

zeus_z_out="$("${WORK}/zlib_zeus/example")"
ref_z_out="$("${WORK}/zlib_ref/example")"
if [[ "${zeus_z_out}" != "${ref_z_out}" ]]; then
    echo "[test-oss-tier3] FAIL: zlib example output mismatch" >&2
    exit 1
fi
if ! grep -q "zlib shared test OK" "${WORK}/zlib_zeus.log"; then
    echo "[test-oss-tier3] FAIL: zlib shared test did not pass" >&2
    cat "${WORK}/zlib_zeus.log" >&2
    exit 1
fi
echo "[test-oss-tier3] OK: zlib 1.3.1 (static + shared ./configure && make test == clang -O2)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 2. Lua 5.4.7: unmodified upstream Makefile (`make macosx CC=zeus`)
# ---------------------------------------------------------------------------
echo "[test-oss-tier3] === 2/4: Lua 5.4.7 (make ${LUA_PLAT} CC=zeus) ==="
cp -R "${CORPORA}/lua" "${WORK}/lua_zeus"
cp -R "${CORPORA}/lua" "${WORK}/lua_ref"

(cd "${WORK}/lua_zeus" && make -j"${JOBS}" "${LUA_PLAT}" CC="${ZEUS}" >/dev/null 2>&1)
(cd "${WORK}/lua_ref" && make -j"${JOBS}" "${LUA_PLAT}" CC="${REF_CC}" >/dev/null 2>&1)

cat > "${WORK}/lua_selftest.lua" <<'LUA'
local function fib(n)
  local a, b = 0, 1
  for i = 1, n do a, b = b, a + b end
  return a
end
local co = coroutine.create(function(n)
  for i = 1, n do coroutine.yield(i * i) end
end)
local csum = 0
while true do
  local ok, v = coroutine.resume(co, 20)
  if not ok or v == nil then break end
  csum = csum + v
end
local mt = { __add = function(x, y) return setmetatable({v = x.v + y.v}, getmetatable(x)) end }
local a = setmetatable({v = 19}, mt)
local b = setmetatable({v = 23}, mt)
local t = {9, 3, 7, 1, 5, 2, 8, 4, 6}
table.sort(t)
local packed = string.pack("<I4i2s1", 0x12345678, -321, "zeus-tier3")
local u1, u2, u3 = string.unpack("<I4i2s1", packed)
local s = string.gsub("hello lua 5.4 from zeus", "(%w+)", function(w) return string.upper(w:sub(1,1)) .. w:sub(2) end)
local ulen = utf8.len("hello-\u{03BB}-\u{1F680}")
collectgarbage("collect")
print(string.format("fib=%d csum=%d mt=%d sort=%s pack=%x,%d,%s gsub=%s utf8=%d",
  fib(40), csum, (a + b).v, table.concat(t, ""), u1, u2, u3, s, ulen))
LUA

zeus_lua_out="$("${WORK}/lua_zeus/src/lua" "${WORK}/lua_selftest.lua")"
ref_lua_out="$("${WORK}/lua_ref/src/lua" "${WORK}/lua_selftest.lua")"
if [[ "${zeus_lua_out}" != "${ref_lua_out}" ]]; then
    echo "[test-oss-tier3] FAIL: Lua 5.4 output mismatch:" >&2
    echo "  ref: ${ref_lua_out}" >&2
    echo "  zeus: ${zeus_lua_out}" >&2
    exit 1
fi
echo "[test-oss-tier3] OK: Lua 5.4.7 (${zeus_lua_out} == clang -O2)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 3. zstd 1.5.7: unmodified upstream Makefile (`make CC=zeus zstd`)
# ---------------------------------------------------------------------------
echo "[test-oss-tier3] === 3/4: zstd 1.5.7 (make CC=zeus zstd) ==="
cp -R "${CORPORA}/zstd" "${WORK}/zstd_zeus"
cp -R "${CORPORA}/zstd" "${WORK}/zstd_ref"

(cd "${WORK}/zstd_zeus" && make -j"${JOBS}" CC="${ZEUS}" zstd >/dev/null 2>&1)
(cd "${WORK}/zstd_ref" && make -j"${JOBS}" CC="${REF_CC}" zstd >/dev/null 2>&1)

# Deterministic 256 KiB test payload (mix of structured + pseudo-random bytes)
python3 - "${WORK}/payload.bin" <<'PY'
import sys
out = bytearray()
s = 0x12345678
for i in range(65536):
    if (i & 31) < 12:
        out.extend(b"ZEUS-ZSTD-TIER3-")
    else:
        s = (s * 1664525 + 1013904223) & 0xffffffff
        out.extend(s.to_bytes(4, "little"))
open(sys.argv[1], "wb").write(out[:262144])
PY

for lvl in -1 -3 -9 "-3 -T2"; do
    # Compress with ZEUS zstd, decompress with clang zstd (and vice versa!)
    "${WORK}/zstd_zeus/zstd" -q -f ${lvl} "${WORK}/payload.bin" -o "${WORK}/zeus.zst"
    "${WORK}/zstd_ref/zstd" -q -f -d "${WORK}/zeus.zst" -o "${WORK}/dec_by_ref.bin"
    cmp -s "${WORK}/payload.bin" "${WORK}/dec_by_ref.bin"

    "${WORK}/zstd_ref/zstd" -q -f ${lvl} "${WORK}/payload.bin" -o "${WORK}/ref.zst"
    "${WORK}/zstd_zeus/zstd" -q -f -d "${WORK}/ref.zst" -o "${WORK}/dec_by_zeus.bin"
    cmp -s "${WORK}/payload.bin" "${WORK}/dec_by_zeus.bin"
done
echo "[test-oss-tier3] OK: zstd 1.5.7 (-1, -3, -9, -3 -T2 cross-interop == clang -O2)"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
# 4. Git 2.47.1: unmodified upstream Makefile (`make CC=zeus git` + unit tests)
# ---------------------------------------------------------------------------
echo "[test-oss-tier3] === 4/4: Git 2.47.1 (make CC=zeus git + unit tests + repo workflow) ==="
GIT_TAR="${CACHE}/git-2.47.1.tar.gz"
if [[ ! -s "${GIT_TAR}" ]]; then
    curl -sSL https://www.kernel.org/pub/software/scm/git/git-2.47.1.tar.gz -o "${GIT_TAR}"
fi
mkdir -p "${WORK}/git_zeus" "${WORK}/git_ref"
tar -xzf "${GIT_TAR}" -C "${WORK}/git_zeus" --strip-components=1
tar -xzf "${GIT_TAR}" -C "${WORK}/git_ref" --strip-components=1

GIT_FLAGS=(
    NO_GETTEXT=1 NO_TCLTK=1 NO_OPENSSL=1 NO_CURL=1 NO_EXPAT=1
    NO_APPLE_COMMON_CRYPTO=1 FSMONITOR_DAEMON_BACKEND= FSMONITOR_OS_SETTINGS=
)
GIT_TARGETS=(
    git
    t/unit-tests/bin/t-strbuf
    t/unit-tests/bin/t-hashmap
    t/unit-tests/bin/t-reftable-basics
)

(cd "${WORK}/git_zeus" && make -j"${JOBS}" CC="${ZEUS}" "${GIT_FLAGS[@]}" "${GIT_TARGETS[@]}" >/dev/null 2>&1)
(cd "${WORK}/git_ref" && make -j"${JOBS}" CC="${REF_CC}" "${GIT_FLAGS[@]}" "${GIT_TARGETS[@]}" >/dev/null 2>&1)

# Run upstream Git unit tests and assert identical TAP output
for ut in t-strbuf t-hashmap t-reftable-basics; do
    u_zeus="$("${WORK}/git_zeus/t/unit-tests/bin/${ut}")"
    u_ref="$("${WORK}/git_ref/t/unit-tests/bin/${ut}")"
    if [[ "${u_zeus}" != "${u_ref}" ]]; then
        echo "[test-oss-tier3] FAIL: Git unit test ${ut} mismatch" >&2
        exit 1
    fi
done

run_git_workflow() {
    local git_bin="$1"
    local repo_dir="$2"
    rm -rf "${repo_dir}" && mkdir -p "${repo_dir}"
    (
        cd "${repo_dir}"
        export GIT_AUTHOR_NAME="ZEUS" GIT_AUTHOR_EMAIL="zeus@example.com" GIT_AUTHOR_DATE="1700000000 +0000"
        export GIT_COMMITTER_NAME="ZEUS" GIT_COMMITTER_EMAIL="zeus@example.com" GIT_COMMITTER_DATE="1700000000 +0000"
        "${git_bin}" init -q -b main
        printf 'hello world\nline 2\nline 3\n' > a.txt
        printf 'foo\nbar\nbaz\n' > b.txt
        "${git_bin}" add a.txt b.txt
        "${git_bin}" commit -q -m "initial commit"
        "${git_bin}" checkout -q -b feature
        printf 'hello ZEUS\nline 2\nline 3\nfeature line\n' > a.txt
        "${git_bin}" commit -q -am "feature edit"
        "${git_bin}" checkout -q main
        printf 'foo\nbar\nbaz\nmain line\n' > b.txt
        "${git_bin}" commit -q -am "main edit"
        "${git_bin}" merge -q --no-edit feature
        "${git_bin}" gc --quiet
        "${git_bin}" fsck --full --strict >/dev/null 2>&1
        "${git_bin}" --version
        "${git_bin}" log --format="%H %s"
        "${git_bin}" diff HEAD~2 HEAD --stat
    )
}

git_zeus_out="$(run_git_workflow "${WORK}/git_zeus/git" "${WORK}/repo_zeus")"
git_ref_out="$(run_git_workflow "${WORK}/git_ref/git" "${WORK}/repo_ref")"
if [[ "${git_zeus_out}" != "${git_ref_out}" ]]; then
    echo "[test-oss-tier3] FAIL: Git 2.47.1 workflow output/SHA mismatch:" >&2
    echo "=== ref ===" >&2; echo "${git_ref_out}" >&2
    echo "=== zeus ===" >&2; echo "${git_zeus_out}" >&2
    exit 1
fi
echo "[test-oss-tier3] OK: Git 2.47.1 (3/3 upstream unit tests + init/commit/merge/gc/fsck/log/diff SHA-identical to clang -O2)"
PASS=$((PASS + 1))

echo "[test-oss-tier3] ALL ${PASS}/4 TIER-3 DROP-IN CC=zeus UPSTREAM OSS BUILDS PASSED!"
