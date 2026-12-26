"""Start Wine while the server socket closes before the client is served."""

import os
from pathlib import Path
import select
import socket
import subprocess
import sys


def server_directory(prefix):
    info = os.stat(prefix)
    return Path(f"/tmp/.wine-{os.getuid()}/server-{info.st_dev:x}-{info.st_ino:x}")


def run(wine, directory, accept):
    path = directory / "socket"
    path.unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(5)
    client = subprocess.Popen(
        [wine, "cmd", "/c", "echo", "connected"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert select.select([listener], [], [], 60)[0], "Wine did not connect"
        if accept:
            listener.accept()[0].close()
        path.unlink()
        listener.close()
        output, errors = client.communicate(timeout=120)
    finally:
        client.kill()
    assert client.returncode == 0 and output.strip() == "connected", (
        client.returncode,
        output,
        errors,
    )


wine = Path(sys.argv[1])
wineserver = wine.with_name("wineserver")
directory = server_directory(os.environ["WINEPREFIX"])
for accept in (False, True):
    subprocess.run([wineserver, "-k"], check=False)
    subprocess.run([wineserver, "-w"], check=True)
    run(wine, directory, accept)
    print(f"server-shutdown-connect:{'accepted' if accept else 'pending'}:ok", flush=True)
