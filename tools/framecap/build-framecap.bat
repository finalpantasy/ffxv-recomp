@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\AI\Recomps\final-fantasy-xv\generated\runtime-oep
cl /nologo /LD /O2 framecap.c d3d11.lib dxguid.lib /link /OUT:framecap.dll
