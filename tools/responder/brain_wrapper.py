import argparse
import os
import stat
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", required=True)
    parser.add_argument("--provider-variable", default="MODEL_PROVIDER_KEY")
    parser.add_argument("--model", required=True)
    parser.add_argument("--tools", required=True, choices=("",))
    options = parser.parse_args()
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG")}
    path = os.environ.get("A2A_PROVIDER_ENV")
    if path:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o400):
                raise ValueError("invalid provider file")
            key = source.read(8193).rstrip("\r\n")
        if not key or len(key) > 8192 or "\n" in key or "\r" in key or "\0" in key:
            raise ValueError("invalid provider file")
        if (options.provider_variable in env or options.provider_variable.startswith("A2A_")
                or not options.provider_variable.isidentifier()):
            raise ValueError("invalid provider variable")
        env[options.provider_variable] = key
    os.execvpe(options.backend, [options.backend, "--model", options.model, "--tools", ""], env)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError):
        sys.exit(2)
