@echo off
python "%~dp0tls-checker.py" %*
exit /b %errorlevel%
