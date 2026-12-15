#!/bin/sh
# Compila y ejecuta (requiere JDK 21 o superior). Uso: sh compilar_y_ejecutar.sh [imagen]
cd "$(dirname "$0")"
rm -rf out
javac -encoding UTF-8 --release 21 -d out src/*.java || exit 1
java -cp out App "$@"
