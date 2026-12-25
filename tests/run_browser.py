"""На Linux с Node, Playwright и Chromium. Коды из тестовой БД остаются в памяти."""
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    directory = Path(__file__).resolve().parent
    with subprocess.Popen([sys.executable, "-I", "-u", str(directory / "browser_fixture.py")],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as fixture:
        try:
            line = fixture.stdout.readline(1024)
            if not line or not line.endswith(b"\n"):
                raise SystemExit("Не удалось запустить изолированный сервер.")
            codes = json.loads(line)
            if set(codes) != {"admin", "reviewer", "anchor"}:
                raise SystemExit("Неверный формат входа в тестовый сервер.")
            result = subprocess.run(["node", str(directory / "browser_panel.cjs")],
                                    env=dict(os.environ, CG10_TEST_CODES=line.decode().strip()),
                                    timeout=150)
            return result.returncode
        finally:
            fixture.stdin.close()
            try:
                fixture.wait(timeout=5)
            except subprocess.TimeoutExpired:
                fixture.terminate()


if __name__ == "__main__":
    sys.exit(main())
