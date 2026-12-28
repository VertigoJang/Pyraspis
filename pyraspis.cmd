@echo off
rem Pyraspis launcher for Windows (wraps packaging\windows\pyraspis.ps1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0packaging\windows\pyraspis.ps1" %*
