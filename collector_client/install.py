"""Install the current user's Windows protocol handler for Network Guardian PRO."""
import os
from pathlib import Path
from shutil import copyfile
import subprocess  # nosec B404
import sys
import venv


def main():
    if sys.platform != "win32":
        raise SystemExit("This installer is for Windows.")
    import winreg

    source = Path(__file__).resolve().parent
    target = Path(os.environ["LOCALAPPDATA"]) / "NetworkGuardianPRO"
    runtime = target / "runtime"
    if not (runtime / "Scripts" / "python.exe").is_file():
        venv.create(runtime, with_pip=True)
    python = runtime / "Scripts" / "python.exe"
    # Paths are determined by the installer. No browser input is used in the command.
    subprocess.run([str(python), "-m", "pip", "install", "-r", str(source / "requirements.txt")],  # nosec B603
                   check=True)
    for name in ("desktop.py", "transport.py", "socket_snapshot.py", "service.json"):
        copyfile(source / name, target / name)

    launcher = runtime / "Scripts" / "pythonw.exe"
    handler = target / "desktop.py"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\guardianpro") as protocol:
        winreg.SetValueEx(protocol, "", 0, winreg.REG_SZ, "URL:Network Guardian PRO")
        winreg.SetValueEx(protocol, "URL Protocol", 0, winreg.REG_SZ, "")
        with winreg.CreateKey(protocol, r"shell\open\command") as command:
            winreg.SetValueEx(command, "", 0, winreg.REG_SZ, f'"{launcher}" "{handler}" "%1"')
    print("Collector installed. Return to the website and click Connect this computer.")


if __name__ == "__main__":
    main()
