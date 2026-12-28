@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "JAVA=java"
if not "%JAVA_HOME%"=="" set "JAVA=%JAVA_HOME%\bin\java.exe"
if "%PORT%"=="" set PORT=18099
if "%UNIDBG_LIB%"=="" set "UNIDBG_LIB=..\unidbg_lib\*"
"%JAVA%" -Dfile.encoding=UTF-8 -cp "classes;%UNIDBG_LIB%" SgServer
