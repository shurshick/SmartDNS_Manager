#!/usr/bin/env python3
"""Build pinned, static musl dependencies for the C11 DNS process on Linux."""
import argparse
import fcntl
import hashlib
import os
import pathlib
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

SOURCES = {
    "unbound": ("1.26.3", "https://nlnetlabs.nl/downloads/unbound/unbound-1.26.3.tar.gz",
                "9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04"),
    "openssl": ("3.5.10", "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz",
                "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"),
    "ngtcp2": ("1.27.1", "https://github.com/ngtcp2/ngtcp2/releases/download/v1.27.1/ngtcp2-1.27.1.tar.gz",
               "dc5dce3e5ac1085af046f0d2f1fd8ef8a1e84d697fdad785893c334aba3ed9f8"),
    "nghttp2": ("1.72.0", "https://github.com/nghttp2/nghttp2/releases/download/v1.72.0/nghttp2-1.72.0.tar.gz",
                "443b05d6cae9ffe934257d350c6fb93a68d0a082503f09030a08f4b32d798dcd"),
    "nghttp3": ("1.20.0", "https://github.com/ngtcp2/nghttp3/releases/download/v1.20.0/nghttp3-1.20.0.tar.gz",
               "ecc01ef634268eddc7a6e817466aa919cb9b7695606ab2aaf5f19d67da38fdd7"),
    "json-c": ("0.19", "https://github.com/json-c/json-c/releases/download/json-c-0.19-20260627/json-c-0.19.tar.gz",
               "37ad0249902e301bd9052bf712e511fcc6acff4ecaad4b5900aad9ce564e26de"),
    "zig": ("0.12.1", "https://ziglang.org/download/0.12.1/zig-linux-x86_64-0.12.1.tar.xz",
            "8860fc9725c2d9297a63008f853e9b11e3c5a2441217f99c1e3104cc6fa4a443"),
}
TARGETS = {
    "amd64": ("x86_64-linux-musl", "linux-generic64", []),
    "arm64": ("aarch64-linux-musl", "linux-generic64", []),
    "armv7": ("arm-linux-musleabihf", "linux-generic32", ["-mcpu=generic+v7a+vfp3d16-neon-d32"]),
    "mipsle": ("mipsel-linux-musl", "linux-generic32", ["-mcpu=mips32", "-msoft-float"]),
    "mips": ("mips-linux-musl", "linux-generic32", ["-mcpu=mips32", "-msoft-float"]),
}

def run(command, cwd=None, env=None, log=None):
    print(" ".join(map(str, command)), flush=True)
    if log:
        with log.open("w") as output:
            subprocess.run(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT, check=True)
    else:
        subprocess.run(command, cwd=cwd, env=env, check=True)

JSON_PATCHES = {
    "json-c-0.19-free-containers.patch": "42836633fce7fa4755ae7245fb302bc040d824be5f9ceaa8ed4510ce4fa2e46b",
    "json-c-0.19-oom.patch": "5613f10da521334af8bb700e5bfdaeba527cb5b360dac723415c738995e8203a",
}

def source(root, name):
    # Architecture builds share downloads and extracted trees.
    with (root / f"{name}-extract.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return extract(root, name)

def extract(root, name):
    version, url, expected = SOURCES[name]
    downloads = root / "downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    archive = downloads / url.rsplit("/", 1)[1]
    if not archive.exists():
        temporary = archive.with_suffix(".download")
        urllib.request.urlretrieve(url, temporary)
        temporary.replace(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"Dependency checksum mismatch: {archive}")
    directory = root / (f"zig-linux-x86_64-{version}" if name == "zig" else f"{name}-{version}")
    patches = []
    if name == "json-c":
        for filename, digest in JSON_PATCHES.items():
            patch = pathlib.Path(__file__).resolve().parents[1] / "third_party/patches" / filename
            if hashlib.sha256(patch.read_bytes()).hexdigest() != digest:
                raise RuntimeError(f"Dependency patch checksum mismatch: {patch}")
            patches.append(patch)
        directory = root / (directory.name + "-" + hashlib.sha256(str(JSON_PATCHES).encode()).hexdigest()[:16])
    if not directory.exists():
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            with tarfile.open(archive) as tar:
                tar.extractall(tmp, filter="data")
            tree = pathlib.Path(tmp) / (f"{name}-{version}" if patches else directory.name)
            for patch in patches:
                run(["patch", "-p1", "--batch", "-i", str(patch)], cwd=tree)
            tree.rename(directory)
    return directory

def build_validator(root, target, prefix, triple, env, jobs):
    hook = pathlib.Path(__file__).resolve().parents[1] / "third_party/patches/unbound-sdm.inc"
    stamp = prefix / "sdm-validator.stamp"
    digest = hashlib.sha256(hook.read_bytes() + pathlib.Path(__file__).read_bytes()).hexdigest()
    library = prefix / "lib/libsdm_unbound.a"
    if library.exists() and stamp.exists() and stamp.read_text() == digest:
        return
    with (root / "unbound-source.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        src = source(root, "unbound")
    directory = target / ("validator-" + digest[:12])
    shutil.copytree(src, directory, dirs_exist_ok=True)
    net = directory / "services/outside_network.c"
    text = net.read_text()
    start = text.index("/* perform first network action */", text.index("serviced_timer_cb(void* arg)"))
    text = text[:start] + hook.read_text() + "\n" + text[text.index("delete:", start):]
    net.write_text(text.replace("void\nserviced_timer_cb(void* arg)",
        "static void serviced_encode(struct serviced_query*, sldns_buffer*, int);\nvoid\nserviced_timer_cb(void* arg)"))
    worker = directory / "libunbound/libworker.c"
    text = worker.read_text().replace("/* fg query is done; exit comm base */",
        "extern void sdm_dnssec_result(int);\n    sdm_dnssec_result(s==sec_status_secure ? 1 : s==sec_status_insecure ? 2 : 0);")
    # The Manager hook handles all network I/O, including TLS. Avoid
    # a second SSL_CTX and a 64k-port scan on every synchronous lookup.
    start = text.index("#ifdef HAVE_SSL\n\tw->sslctx = connect_sslctx_create")
    text = text[:start] + text[text.index("#endif", start)+6:]
    text = text.replace("numports = cfg_condense_ports(cfg, &ports);",
                        "ports = calloc(1, sizeof(*ports)); numports = ports ? 1 : 0; if (ports) ports[0] = 53000;")
    # Foreground workers are short-lived but their region pools persist
    # per context. Additional regions are allocated on demand.
    for file, old, new in [
        # Concurrent first DNSSEC lookups can both enter libunbound's
        # lazy arc4 lock setup. Use one process-lifetime POSIX mutex.
        ("compat/arc4_lock.c", """static lock_quick_type arc4lock;
static int arc4lockinit = 0;

void _ARC4_LOCK(void)
{
	if(!arc4lockinit) {
		arc4lockinit = 1;
		lock_quick_init(&arc4lock);
	}
	lock_quick_lock(&arc4lock);
}

void _ARC4_UNLOCK(void)
{
	lock_quick_unlock(&arc4lock);
}

void _ARC4_LOCK_DESTROY(void)
{
	if(arc4lockinit) {
		arc4lockinit = 0;
		lock_quick_destroy(&arc4lock);
	}
}""", """#include <pthread.h>
static pthread_mutex_t arc4lock = PTHREAD_MUTEX_INITIALIZER;
void _ARC4_LOCK(void) { pthread_mutex_lock(&arc4lock); }
void _ARC4_UNLOCK(void) { pthread_mutex_unlock(&arc4lock); }
void _ARC4_LOCK_DESTROY(void) { }"""),
        ("util/alloc.c", "alloc->max_reg_blocks = 100;", "alloc->max_reg_blocks = 2;"),
        # Never turn a failed DS/DNSKEY fetch into a cached failure for
        # an entire zone. A bogus answer still fails this validation.
        ("validator/val_kcache.c", "struct key_entry_key* k = key_entry_copy(kkey, copy_reason);",
         "if(key_entry_isbad(kkey)) return;\n\tstruct key_entry_key* k = key_entry_copy(kkey, copy_reason);")
    ]:
        path = directory / file
        original = path.read_text()
        if original.count(old) != 1:
            raise RuntimeError("Unexpected validator source: " + file)
        path.write_text(original.replace(old, new))
    worker.write_text(text.replace("edns->bits = EDNS_DO;",
        "extern int sdm_dnssec_do(void);\n    edns->bits = sdm_dnssec_do() ? EDNS_DO : 0;"))
    # libexpat is only linked into unbound-anchor, never built or used here.
    configure = directory / "configure"
    text = configure.read_text()
    configure.write_text(text[:text.index("# check for libexpat")] + text[text.index("# hiredis (redis C client"):])
    args = ["./configure", "--prefix=" + str(prefix), "--with-ssl=" + str(prefix),
            "--without-libevent", "--disable-shared", "--enable-static",
            "--disable-flto", "--with-libunbound-only", "--disable-gost"]
    if triple:
        args += ["--build=x86_64-pc-linux-gnu", "--host=" + triple]
    flags = dict(env, CPPFLAGS="-I" + str(prefix / "include"),
                 LDFLAGS="-L" + str(prefix / "lib") + (" -static" if triple else ""))
    run(args, cwd=directory, env=flags, log=target / "validator-config.log")
    run(["make", "-j" + str(jobs), "libunbound.la"], cwd=directory, env=flags,
        log=target / "validator-build.log")
    shutil.copyfile(directory / ".libs/libunbound.a", library)
    shutil.copyfile(directory / "libunbound/unbound.h", prefix / "include/unbound.h")
    stamp.write_text(digest)

def build(root, architecture, jobs):
    native = architecture == "native"
    triple, openssl_target, flags = (None, "linux-x86_64", []) if native else TARGETS[architecture]
    target = root / ("armv7-vfpv3d16" if architecture == "armv7" else architecture + "-baseline" if architecture in ('mipsle','mips') else architecture)
    prefix = target / "prefix"
    target.mkdir(parents=True, exist_ok=True)
    cc = target / "cc"
    ar = target / "ar"
    ranlib = target / "ranlib"
    if native:
        if os.uname().machine != "x86_64":
            raise RuntimeError("The native sanitizer prefix requires Linux x86_64")
        tools = tuple(shutil.which(name) for name in ("cc", "ar", "ranlib"))
        if not all(tools):
            raise RuntimeError("Native dependency builds require cc, ar and ranlib")
        commands = [[tool] for tool in tools]
    else:
        zig = str(source(root, "zig") / "zig")
        commands = [[zig, "cc", "-target", triple, *flags], [zig, "ar"], [zig, "ranlib"]]
    for wrapper, command in zip((cc, ar, ranlib), commands):
        wrapper.write_text("#!/bin/sh\nexec " + shlex.join(command) + ' "$@"\n')
        wrapper.chmod(0o755)
    toolchain = target / "toolchain.cmake"
    toolchain.write_text(
        ('' if native else 'set(CMAKE_SYSTEM_NAME Linux)\n') + f'set(CMAKE_C_COMPILER "{cc}")\n'
        f'set(CMAKE_AR "{ar}")\nset(CMAKE_RANLIB "{ranlib}")\n'
        'set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)\n'
        f'set(CMAKE_FIND_ROOT_PATH "{prefix}")\n'
        'set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)\nset(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)\n'
        'set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)\nset(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)\n')
    env = os.environ.copy()
    env.update(CC=str(cc), AR=str(ar), RANLIB=str(ranlib), CFLAGS="-Os -ffunction-sections -fdata-sections",
               LDFLAGS="-static", PKG_CONFIG_LIBDIR=str(prefix / "lib/pkgconfig"),
               PKG_CONFIG_PATH=str(prefix / "lib/pkgconfig"))
    if not native:
        env["CFLAGS"]="-Oz -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables"
    openssl = source(root, "openssl")
    build_ssl = target / (openssl.name + ("" if native else "-size"))
    thread_stamp=prefix / ("openssl-threads-locks-v2.stamp" if architecture in ('mips','mipsle') else "openssl-threads-v1.stamp")
    thread_stamp = prefix / (build_ssl.name + "-" + thread_stamp.name)
    if not all((prefix / "lib" / lib).exists() for lib in ("libssl.a", "libcrypto.a")) or not thread_stamp.exists():
        build_ssl.mkdir(exist_ok=True)
        ssl_env=env.copy()
        if not native:
            ssl_env["CFLAGS"]+=" -DOPENSSL_SMALL_FOOTPRINT"
        # Configure treats LDFLAGS=-static as an instruction to disable threads.
        # no-shared builds static libraries; the final executable supplies -static.
        ssl_env['LDFLAGS']=''
        if architecture in ('mips','mipsle'):
            # Zig does not provide libatomic's runtime lock-free query on MIPS32.
            # OpenSSL supplies pthread-backed atomic fallbacks for this toolchain.
            ssl_env['CPPFLAGS']='-DBROKEN_CLANG_ATOMICS'
        run(["perl", str(openssl / "Configure"), openssl_target, "--prefix=" + str(prefix),
             "--libdir=lib", "--openssldir=/etc/ssl", "no-shared", "no-tests", "no-docs",
             "no-module", "no-dso", "no-asm", "no-legacy", "no-engine", "threads"],
            cwd=build_ssl, env=ssl_env, log=target / "openssl-config.log")
        run(["make", f"-j{jobs}", "build_libs"], cwd=build_ssl, env=ssl_env, log=target / "openssl-build.log")
        run(["make", "install_dev"], cwd=build_ssl, env=ssl_env, log=target / "openssl-install.log")
        if '#  define OPENSSL_THREADS' not in (prefix / 'include/openssl/configuration.h').read_text():
            raise RuntimeError('OpenSSL threading support missing')
        thread_stamp.write_text('OpenSSL threads enabled\n')
    build_validator(root, target, prefix, triple, env, jobs)
    for name in ("ngtcp2", "nghttp2", "nghttp3", "json-c"):
        src = source(root, name)
        libraries = {"ngtcp2": ("ngtcp2", "ngtcp2_crypto_ossl"), "nghttp2": ("nghttp2",),
                     "nghttp3": ("nghttp3",), "json-c": ("json-c",)}[name]
        # Never reuse a previous version or its CMake cache after a recipe change.
        digest = hashlib.sha256(pathlib.Path(__file__).read_bytes() + str(src).encode()).hexdigest()
        directory = target / (name + "-" + digest[:16])
        stamp = prefix / (name + ".stamp")
        if (stamp.exists() and stamp.read_text() == digest and
                all((prefix / "lib" / f"lib{lib}.a").is_file() for lib in libraries)):
            continue
        stamp.unlink(missing_ok=True)
        args = ["cmake", "-S", str(src), "-B", str(directory), "-G", "Ninja",
                "-DCMAKE_TOOLCHAIN_FILE=" + str(toolchain), "-DCMAKE_BUILD_TYPE=MinSizeRel",
                "-DCMAKE_INSTALL_PREFIX=" + str(prefix), "-DCMAKE_INSTALL_LIBDIR=lib",
                "-DBUILD_SHARED_LIBS=OFF", "-DBUILD_TESTING=OFF"]
        if name == "ngtcp2":
            # Each DNS session carries just one live exchange. Avoid retaining
            # blocks of streams, frames and retransmit entries per idle socket.
            args += ["-DCMAKE_C_FLAGS=-DNOMEMPOOL", "-DENABLE_LIB_ONLY=ON", "-DENABLE_STATIC_LIB=ON", "-DENABLE_SHARED_LIB=OFF",
                     "-DENABLE_OPENSSL=ON", "-DENABLE_GNUTLS=OFF", "-DENABLE_BORINGSSL=OFF",
                     "-DENABLE_PICOTLS=OFF", "-DOPENSSL_ROOT_DIR=" + str(prefix),
                     "-DOPENSSL_USE_STATIC_LIBS=TRUE"]
        elif name == "nghttp2":
            args += ["-DENABLE_LIB_ONLY=ON", "-DBUILD_STATIC_LIBS=ON"]
        elif name == "nghttp3":
            args += ["-DENABLE_LIB_ONLY=ON", "-DENABLE_STATIC_LIB=ON", "-DENABLE_SHARED_LIB=OFF"]
        else:
            args += ["-DDISABLE_WERROR=ON", "-DENABLE_THREADING=ON", "-DBUILD_APPS=OFF"]
        run(args, env=env, log=target / f"{name}-config.log")
        run(["cmake", "--build", str(directory), "-j", str(jobs)], env=env, log=target / f"{name}-build.log")
        run(["cmake", "--install", str(directory)], env=env, log=target / f"{name}-install.log")
        stamp.write_text(digest)
    print(f"{architecture}: dependencies ready at {prefix}", flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path.home() / "smartdns-c11-build")
    parser.add_argument("--arch", choices=[*TARGETS, "native"], required=True)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    build(args.root.resolve(), args.arch, args.jobs)
