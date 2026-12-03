@echo off
rem Adjust this path to your Visual Studio installation.
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d %~dp0
cl /nologo /O2 /arch:AVX2 debugger.c /Fe:debugger.exe dbghelp.lib psapi.lib user32.lib
