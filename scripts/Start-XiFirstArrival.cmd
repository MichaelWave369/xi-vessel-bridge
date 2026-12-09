@echo off
cd /d "%~dp0.."
py -3 reference\python\xi_first_arrival.py
if errorlevel 1 pause
