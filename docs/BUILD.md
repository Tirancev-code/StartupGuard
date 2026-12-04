# Сборка и тесты StartupGuard

Из корня репозитория в PowerShell с Python 3.13 x64:

```powershell
py -3.13 -m pip install -r source/requirements.txt
$env:PYTHONPATH = "$PWD\source"
$env:QT_QPA_PLATFORM = 'offscreen'
py -3.13 -m compileall -q source tests
py -3.13 -m unittest discover -s tests -v
py -3.13 -m PyInstaller --onedir --windowed --uac-admin --name StartupGuard --version-file source/version_info.txt --icon source/StartupMonitor.ico --add-data 'source/StartupMonitor.ico;.' source/StartupMonitor64.py
```
