@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d %~dp0
cl /nologo /O2 /arch:AVX2 restore.c /Fe:restore.exe user32.lib d3d11.lib dxgi.lib dxguid.lib
