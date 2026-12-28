@echo off
set DIR=%~dp0

if EXIST "%DIR%\..\backend\server\conf" copy "%DIR%\httpd.json" "%DIR%\..\backend\server\conf\"

REM the APIBoss app's own NPMs
if EXIST "%DIR%\..\backend\apps\apiboss\package.json" (
    pushd "%DIR%\..\backend\apps\apiboss"
    call npm ci --omit=dev
    popd
)
