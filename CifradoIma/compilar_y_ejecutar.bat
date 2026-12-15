@echo off
REM Compila y ejecuta (requiere JDK 21 o superior)
cd /d "%~dp0"
if exist out rmdir /s /q out
javac -encoding UTF-8 --release 21 -d out src\*.java
if errorlevel 1 (pause & exit /b 1)
java -cp out App %*
