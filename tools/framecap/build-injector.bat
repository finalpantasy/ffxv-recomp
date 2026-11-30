@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\AI\Recomps\final-fantasy-xv\generated\runtime-oep
cl /nologo /O2 injector.c /Fe:injector.exe psapi.lib
