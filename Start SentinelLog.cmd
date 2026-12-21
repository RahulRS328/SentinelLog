@echo off
title SentinelLog v2.0 - Close this window to stop
powershell.exe -NoProfile -File "%~dp0Monitor.ps1"
if errorlevel 1 pause
