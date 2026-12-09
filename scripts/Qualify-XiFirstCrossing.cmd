@echo off
cd /d "%~dp0.."
py -3 -m unittest discover -s tests -p "test_xi_first_crossing.py" -v
if errorlevel 1 exit /b 1
echo Synthetic HTTPS qualification passed. Live authority remains disabled.
