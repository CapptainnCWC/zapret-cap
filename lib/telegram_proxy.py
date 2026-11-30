"""User-local Flowseal proxy and end-to-end MTProto diagnostics."""
import argparse
import asyncio
from configparser import ConfigParser, Error as ConfigError
from contextlib import suppress
import errno
import fcntl
import hashlib
import logging
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))

HOST = "127.0.0.1"
PORT = 1444
ROUTES = (2, -2, 4, -4)
CHECK_TIMEOUT = 15
START_TIMEOUT = 8
AUTOSTART_DESKTOP = "org.zapretcap.ZapretCap.Telegram.desktop"


def directory(variable, default):
    return Path(os.environ.get(variable) or default) / "zapret-cap" / "telegram"


def state_dir():
    return directory("XDG_STATE_HOME", Path.home() / ".local/state")


def runtime_dir():
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    return Path(runtime) / "zapret-cap" / "telegram" if runtime else state_dir()


def autostart_path():
    config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return config / "autostart" / AUTOSTART_DESKTOP


def autostart_enabled():
    entry = ConfigParser(interpolation=None)
    if not entry.read(autostart_path(), encoding="utf-8"):
        return False
    return (not entry.getboolean("Desktop Entry", "Hidden", fallback=False)
            and entry.getboolean("Desktop Entry", "X-GNOME-Autostart-enabled", fallback=True))


def desktop_value(value):
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def set_autostart(enabled):
    target = autostart_path()
    if not enabled:
        target.unlink(missing_ok=True)
        return
    executable = str(Path(__file__).resolve().parents[1] / "zapret")
    # Exec has its own quoting in addition to the desktop entry's value escaping.
    argument = "".join("\\" + char if char in '\\"$`' else char for char in executable.replace("%", "%%"))
    command = desktop_value(f'"{argument}" telegram start')
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=target.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("[Desktop Entry]\n"
                         "Type=Application\n"
                         "Name=Zapret Cap — Telegram Proxy\n"
                         f"Exec={command}\n"
                         f"TryExec={desktop_value(executable)}\n"
                         "Terminal=false\n")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)


def prepare_directory(path):
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise RuntimeError("Папка прокси должна быть доступна только текущему пользователю.")


def proxy_secret():
    location = state_dir()
    prepare_directory(location)
    with (location / "secret.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = location / "secret"
        if not path.exists():
            temporary = location / "secret.new"
            with open(temporary, "w", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(secrets.token_hex(16))
            temporary.replace(path)
        value = bytes.fromhex(path.read_text(encoding="ascii").strip())
        if len(value) != 16:
            raise RuntimeError("Повреждён локальный ключ прокси Telegram.")
        return value


def control(command):
    path = runtime_dir() / "control.sock"
    if not path.exists():
        return False
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(1)
            connection.connect(str(path))
            connection.sendall(command)
            return connection.recv(16) == b"ok"
    except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
        return False


def connection_link():
    if not control(b"status"):
        raise RuntimeError("Сначала включите прокси Telegram.")
    return f"tg://proxy?server={HOST}&port={PORT}&secret=dd{proxy_secret().hex()}"


async def run_core(stop, secret, port):
    try:
        from tgws_vendor.proxy import tg_ws_proxy as core
    except ImportError as error:
        raise RuntimeError("Для TG WS Proxy нужны системные Python-модули HTTPX, h2 и certifi.") from error

    core.proxy_config.host = HOST
    core.proxy_config.port = port
    core.proxy_config.secret = secret.hex()
    task = asyncio.create_task(core._run(stop))
    try:
        while not task.done():
            server = core._server_instance
            if server is not None and server.is_serving():
                return task, server.sockets[0].getsockname()[1]
            await asyncio.sleep(0.025)
        await task
        raise RuntimeError("Ядро прокси завершилось до запуска.")
    except BaseException:
        stop.set()
        if not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        raise


async def serve(ready_fd):
    location = runtime_dir()
    prepare_directory(location)
    with (location / "process.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("Прокси Telegram уже запущен или запускается.") from error

        path = location / "control.sock"
        path.unlink(missing_ok=True)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)

        async def on_control(reader, writer):
            try:
                request = await asyncio.wait_for(reader.read(16), 1)
                if request == b"stop":
                    stop.set()
                if request == b"stop" or (request == b"status" and not task.done()):
                    writer.write(b"ok")
                    await writer.drain()
            except (OSError, asyncio.TimeoutError):
                pass
            finally:
                writer.close()

        task, _ = await run_core(stop, proxy_secret(), PORT)
        try:
            async with await asyncio.start_unix_server(on_control, path):
                os.write(ready_fd, b"ok")
                await task
        finally:
            stop.set()
            try:
                await task
            finally:
                path.unlink(missing_ok=True)


def start():
    if control(b"status"):
        return
    read_fd, write_fd = os.pipe()
    process = None
    try:
        with os.fdopen(read_fd, "rb", buffering=0) as pipe:
            try:
                process = subprocess.Popen(
                    [sys.executable, "-I", __file__, "serve", str(write_fd)],
                    pass_fds=(write_fd,), start_new_session=True, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            finally:
                os.close(write_fd)
            ready, _, _ = select.select([pipe], [], [], START_TIMEOUT)
            reply = pipe.read(4096) if ready else b""
        if reply == b"ok":
            return
        raise RuntimeError(reply.decode(errors="replace") or "Прокси Telegram не запустился.")
    except BaseException:
        if process is not None and process.poll() is None:
            with suppress(ProcessLookupError):
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        raise


def stop():
    if control(b"stop"):
        deadline = time.monotonic() + START_TIMEOUT
        while control(b"status"):
            if time.monotonic() >= deadline:
                raise RuntimeError("Прокси Telegram ещё завершает работу.")
            time.sleep(0.05)


def client_handshake(route, secret):
    from tgws_vendor.proxy._aes import Cipher, algorithms, modes
    from tgws_vendor.proxy.utils import PROTO_TAG_SECURE, RESERVED_CONTINUE, RESERVED_FIRST_BYTES, RESERVED_STARTS

    while True:
        init = bytearray(os.urandom(64))
        if (init[0] not in RESERVED_FIRST_BYTES and bytes(init[:4]) not in RESERVED_STARTS
                and init[4:8] != RESERVED_CONTINUE):
            break

    def cipher(material):
        key = hashlib.sha256(material[:32] + secret).digest()
        return Cipher(algorithms.AES(key), modes.CTR(material[32:])).encryptor()

    send, receive = cipher(init[8:56]), cipher(init[8:56][::-1])
    init[56:62] = PROTO_TAG_SECURE + struct.pack("<h", route)
    init[56:] = send.update(init)[56:]
    return init, send, receive


def validate_reply(body, nonce):
    if len(body) < 40:
        raise ValueError("Слишком короткий ответ MTProto")
    auth, _, size, constructor = struct.unpack_from("<QQII", body)
    if auth or not 36 <= size <= len(body) - 20 or constructor != 0x05162463 or body[24:40] != nonce:
        raise ValueError("Telegram вернул неожиданный ответ MTProto")


async def probe_route(port, secret, route):
    async def exchange():
        reader, writer = await asyncio.open_connection(HOST, port)
        try:
            handshake, send, receive = client_handshake(route, secret)
            writer.write(handshake)
            message = 0
            for _ in range(2):
                message = max((time.time_ns() * (1 << 32) // 10**9) & ~3, message + 4)
                nonce = os.urandom(16)
                writer.write(send.update(struct.pack("<IQQII16s", 40, 0, message, 20, 0xBE7E8EF1, nonce)))
                await writer.drain()
                size, = struct.unpack("<I", receive.update(await reader.readexactly(4)))
                if not 4 <= size <= 64 * 1024:
                    raise ValueError("Некорректная длина ответа MTProto")
                validate_reply(receive.update(await reader.readexactly(size)), nonce)
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        await asyncio.wait_for(exchange(), CHECK_TIMEOUT)
        result = "два ответа MTProto"
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError) as error:
        label = "истекло время ответа" if isinstance(error, (TimeoutError, asyncio.TimeoutError)) else str(error)
        result = label or "соединение прервано"
    channel = "медиа" if route < 0 else "основное"
    print(f"DC {abs(route)} · {channel} · {result}", flush=True)
    return result == "два ответа MTProto"


async def check():
    async def verify(port, secret):
        results = await asyncio.gather(*(probe_route(port, secret, route) for route in ROUTES))
        print(f"Проверка Telegram: прошло {sum(results)} из {len(ROUTES)}.", flush=True)
        return 0 if all(results) else 1

    if control(b"status"):
        return await verify(PORT, proxy_secret())

    stop_event = asyncio.Event()
    secret = secrets.token_bytes(16)
    task, port = await run_core(stop_event, secret, 0)
    try:
        return await verify(port, secret)
    finally:
        stop_event.set()
        await task


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("start", "stop", "status", "link", "check", "autostart", "serve"))
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    if args.command == "serve":
        try:
            ready_fd = int(args.argument)
        except (ValueError, TypeError):
            parser.error("serve requires a startup pipe")
    elif args.command == "autostart" and args.argument not in ("on", "off", "status"):
        parser.error("Укажите: telegram autostart on|off|status.")
    # The upstream INFO log includes the local proxy key.
    logging.disable(logging.CRITICAL)
    try:
        if args.command == "start":
            start()
            print("Прокси Telegram включён.")
        elif args.command == "stop":
            stop()
            print("Прокси Telegram выключен.")
        elif args.command == "status":
            print("on" if control(b"status") else "off")
        elif args.command == "link":
            print(connection_link())
        elif args.command == "check":
            return asyncio.run(check())
        elif args.command == "autostart":
            if args.argument == "status":
                print("on" if autostart_enabled() else "off")
            else:
                enabled = args.argument == "on"
                set_autostart(enabled)
                print("Автозапуск прокси Telegram включён." if enabled else "Автозапуск прокси Telegram выключен.")
        else:
            asyncio.run(serve(ready_fd))
    except (OSError, RuntimeError, ValueError, ConfigError) as error:
        message = str(error)
        if isinstance(error, OSError) and error.errno == errno.EADDRINUSE:
            message = f"Локальный порт прокси Telegram {PORT} занят."
        if args.command == "serve":
            with suppress(OSError):
                os.write(ready_fd, message.encode())
        else:
            print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
