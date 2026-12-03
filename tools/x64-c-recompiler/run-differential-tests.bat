@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d %~dp0
if not defined PYTHON set PYTHON=python
"%PYTHON%" tests\verify.py || exit /b 1
"%PYTHON%" tests\verify_cpu.py || exit /b 1
