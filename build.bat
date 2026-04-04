@echo off
setlocal enabledelayedexpansion

set "PROJECT_DIR=%~dp0"
if "!PROJECT_DIR:~-1!"=="\" set "PROJECT_DIR=!PROJECT_DIR:~0,-1!"

if not defined BUILD_DIR  set "BUILD_DIR=build"
if not defined JOBS       set "JOBS=%NUMBER_OF_PROCESSORS%"

set "BUILD_TYPE=Debug"
set "MODE=all"

for %%a in (%*) do (
    if /i "%%a"=="help"   goto :usage
    if /i "%%a"=="-h"     goto :usage
    if /i "%%a"=="--help" goto :usage
)

:parse_args
if "%~1"=="" goto :args_done
call :handle_arg "%~1"
if errorlevel 1 exit /b 1
shift
goto :parse_args
:args_done

set "BUILD_PATH=!PROJECT_DIR!\!BUILD_DIR!"

set "START_TIME=%TIME: =0%"
set "BUILD_FAILED=0"

echo.
echo  ======================================================
echo   strike_wire build script
echo   Mode:       %MODE%
echo   Config:     %BUILD_TYPE%
echo   Build dir:  %BUILD_PATH%
echo   Jobs:       %JOBS%
echo  ======================================================
echo.

call :find_vs
if errorlevel 1 exit /b 1

if defined VSCMD_VER (
    echo [OK] MSVC environment already active
) else (
    echo [..] Setting up MSVC x64 environment...
    call "!VCVARSALL!" x64 >nul 2>&1
    if not defined VSCMD_VER (
        echo [ERROR] vcvarsall.bat failed to set up environment.
        exit /b 1
    )
    echo [OK] MSVC environment ready
)

call :find_cmake
if errorlevel 1 exit /b 1

call :find_ninja
if errorlevel 1 exit /b 1

call :find_qt
if errorlevel 1 exit /b 1

echo.

if /i "%MODE%"=="clean" (
    echo [..] Cleaning build directory...
    if exist "%BUILD_PATH%" rmdir /s /q "%BUILD_PATH%" 2>nul
    echo [OK] Cleaned.
    echo.
)

if /i "%MODE%"=="reconfigure" (
    echo [..] Removing CMake cache ^(preserving downloaded deps^)...
    if exist "%BUILD_PATH%\CMakeCache.txt" del /q "%BUILD_PATH%\CMakeCache.txt" 2>nul
    if exist "%BUILD_PATH%\CMakeFiles" rmdir /s /q "%BUILD_PATH%\CMakeFiles" 2>nul
    if exist "%BUILD_PATH%\build.ninja" del /q "%BUILD_PATH%\build.ninja" 2>nul
    echo [OK] Cache cleared.
    echo.
)

set "NEEDS_CONFIGURE=0"
if not exist "%BUILD_PATH%\CMakeCache.txt" set "NEEDS_CONFIGURE=1"

if "!NEEDS_CONFIGURE!"=="1" (
    echo [..] Configuring CMake...
    "!CMAKE_EXE!" -B "!BUILD_PATH!" -S "!PROJECT_DIR!" -G Ninja -DCMAKE_BUILD_TYPE=!BUILD_TYPE! "-DCMAKE_MAKE_PROGRAM=!NINJA_EXE!" "-DCMAKE_PREFIX_PATH=!QT_PREFIX_PATH!" -DCMAKE_CXX_COMPILER=cl -DBUILD_TESTING=ON
    if errorlevel 1 (
        echo.
        echo [ERROR] CMake configure failed.
        exit /b 1
    )
    echo [OK] Configure complete.
) else (
    echo [OK] Build already configured  -- run "build.bat reconfigure" to force
)

if /i "%MODE%"=="configure" goto :done
if /i "%MODE%"=="reconfigure" goto :done
echo.

if /i "%MODE%"=="test" goto :build_tests

echo [..] Building strike_wire  (!BUILD_TYPE!, !JOBS! jobs)...
"!CMAKE_EXE!" --build "!BUILD_PATH!" --config !BUILD_TYPE! --target strike_wire -j !JOBS!
if errorlevel 1 (
    echo.
    echo [ERROR] Main app build failed.
    set "BUILD_FAILED=1"
    goto :done
)
echo [OK] strike_wire built successfully.
echo.

if /i "%MODE%"=="app" goto :done
if /i "%MODE%"=="installer" goto :build_installer

:build_tests
echo [..] Building tests  (!BUILD_TYPE!, !JOBS! jobs)...
"!CMAKE_EXE!" --build "!BUILD_PATH!" --config !BUILD_TYPE! --target strike_wire_tests -j !JOBS!
if errorlevel 1 (
    echo.
    echo [ERROR] Test build failed.
    set "BUILD_FAILED=1"
    goto :done
)
echo [OK] Tests built successfully.
echo.

set "TEST_EXE=%BUILD_PATH%\tests\strike_wire_tests.exe"
if not exist "!TEST_EXE!" (
    echo [ERROR] Test executable not found at: !TEST_EXE!
    set "BUILD_FAILED=1"
    goto :done
)

echo [..] Deploying Qt DLLs for test executable...
set "WINDEPLOYQT_EXE=%QT_PREFIX_PATH%\bin\windeployqt.exe"
if exist "!WINDEPLOYQT_EXE!" (
    "!WINDEPLOYQT_EXE!" --no-translations --no-opengl-sw --no-system-d3d-compiler "!TEST_EXE!" >nul 2>&1
)

echo [..] Running tests...
echo.
echo  ------------------------------------------------------

"!TEST_EXE!"
set "TEST_RESULT=!errorlevel!"

echo  ------------------------------------------------------
echo.

if !TEST_RESULT! equ 0 (
    echo [OK] All tests passed.
) else (
    echo [FAIL] Some tests failed  exit code: !TEST_RESULT!
    set "BUILD_FAILED=1"
)

:build_installer
echo [..] Building installer...

if not exist "%BUILD_PATH%\strike_wire.exe" (
    echo [ERROR] strike_wire.exe not found in %BUILD_PATH%.
    echo         Run "build.bat release app" first.
    set "BUILD_FAILED=1"
    goto :done
)

set "APP_VERSION="
for /f "usebackq tokens=*" %%L in ("%PROJECT_DIR%\CMakeLists.txt") do (
    if not defined APP_VERSION (
        echo %%L | findstr /c:"project(strike_wire VERSION" >nul 2>&1
        if not errorlevel 1 (
            for %%w in (%%L) do (
                if not defined APP_VERSION (
                    echo %%w | findstr /r "^[0-9][0-9]*\.[0-9]" >nul 2>&1
                    if not errorlevel 1 set "APP_VERSION=%%w"
                )
            )
        )
    )
)
if not defined APP_VERSION (
    echo [ERROR] Could not extract version from CMakeLists.txt
    set "BUILD_FAILED=1"
    goto :done
)
echo [OK] Version: !APP_VERSION!

set "ISCC_EXE="
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" (
    set "ISCC_EXE=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
)
if not defined ISCC_EXE (
    if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" (
        set "ISCC_EXE=%ProgramFiles%\Inno Setup 6\ISCC.exe"
    )
)
if not defined ISCC_EXE (
    where iscc >nul 2>&1
    if not errorlevel 1 (
        for /f "delims=" %%i in ('where iscc 2^>nul') do (
            if not defined ISCC_EXE set "ISCC_EXE=%%i"
        )
    )
)
if not defined ISCC_EXE (
    echo [ERROR] Inno Setup 6 ^(ISCC.exe^) not found.
    echo         Install from https://jrsoftware.org/isdownload.php
    set "BUILD_FAILED=1"
    goto :done
)
echo [OK] Inno Setup: !ISCC_EXE!

if not exist "%PROJECT_DIR%\dist" mkdir "%PROJECT_DIR%\dist"

"!ISCC_EXE!" /DAppVersion=!APP_VERSION! "%PROJECT_DIR%\installer\setup.iss"
if errorlevel 1 (
    echo [ERROR] Installer build failed.
    set "BUILD_FAILED=1"
    goto :done
)
echo [OK] Installer built: dist\StrikeWire-!APP_VERSION!-Setup.exe
goto :done

:done
set "END_TIME=%TIME: =0%"
call :elapsed "!START_TIME!" "!END_TIME!"

echo.
echo  ======================================================
if !BUILD_FAILED! equ 0 (
    echo   BUILD SUCCEEDED  [!ELAPSED!]
) else (
    echo   BUILD FAILED     [!ELAPSED!]
)
echo  ======================================================
echo.

if !BUILD_FAILED! equ 0 ( exit /b 0 ) else ( exit /b 1 )


:handle_arg
set "_arg=%~1"
if /i "!_arg!"=="release"     ( set "BUILD_TYPE=Release"    & exit /b 0 )
if /i "!_arg!"=="debug"       ( set "BUILD_TYPE=Debug"      & exit /b 0 )
if /i "!_arg!"=="clean"       ( set "MODE=clean"            & exit /b 0 )
if /i "!_arg!"=="test"        ( set "MODE=test"             & exit /b 0 )
if /i "!_arg!"=="app"         ( set "MODE=app"              & exit /b 0 )
if /i "!_arg!"=="configure"   ( set "MODE=configure"        & exit /b 0 )
if /i "!_arg!"=="reconfigure" ( set "MODE=reconfigure"      & exit /b 0 )
if /i "!_arg!"=="installer"   ( set "MODE=installer"        & exit /b 0 )
echo [ERROR] Unknown argument: %~1
echo         Run "build.bat help" for usage.
exit /b 1


:usage
echo.
echo  strike_wire build script
echo.
echo  Usage: build.bat [config] [mode]
echo.
echo  Configs:
echo    debug         Debug build (default)
echo    release       Release build
echo.
echo  Modes:
echo    all           Build app + tests + run tests (default)
echo    app           Build app only
echo    test          Build and run tests only
echo    configure     Run CMake configure only
echo    reconfigure   Clear CMake cache and reconfigure (keeps downloaded deps)
echo    clean         Delete entire build directory and reconfigure
echo    installer     Build installer (requires prior release build + Inno Setup 6)
echo    help          Show this message
echo.
echo  Examples:
echo    build.bat                 Debug build, app + tests
echo    build.bat release         Release build, app + tests
echo    build.bat app             Debug build, app only
echo    build.bat release app     Release build, app only
echo    build.bat release test    Release build, tests only
echo    build.bat reconfigure     Re-run CMake without re-downloading deps
echo    build.bat clean release   Clean + release build
    build.bat installer       Build installer from last release build
echo.
echo  Environment variables:
echo    QT_PREFIX_PATH   Path to Qt MSVC installation (auto-detected from C:\Qt if unset)
echo    BUILD_DIR        Build output directory (default: build)
echo    JOBS             Parallel build jobs (default: %NUMBER_OF_PROCESSORS%)
echo.
exit /b 0


:find_vs
set "VSWHERE_EXE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE_EXE%" (
    echo [ERROR] vswhere.exe not found. Install Visual Studio or Build Tools.
    exit /b 1
)

set "_TMP=%TEMP%\sw_vswhere.tmp"
"%VSWHERE_EXE%" -prerelease -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%_TMP%" 2>nul
set /p VS_PATH=<"%_TMP%"
del "%_TMP%" 2>nul

if not defined VS_PATH (
    echo [ERROR] No Visual Studio with C++ tools found.
    echo         Install the "Desktop development with C++" workload.
    exit /b 1
)
echo [OK] Visual Studio: %VS_PATH%

set "VCVARSALL=%VS_PATH%\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%VCVARSALL%" (
    echo [ERROR] vcvarsall.bat not found at: %VCVARSALL%
    exit /b 1
)
exit /b 0

:find_cmake
set "CMAKE_EXE="

where cmake >nul 2>&1
if not errorlevel 1 (
    for /f "delims=" %%i in ('where cmake 2^>nul') do (
        if not defined CMAKE_EXE set "CMAKE_EXE=%%i"
    )
)

if not defined CMAKE_EXE (
    set "_TMP=%TEMP%\sw_cmake.tmp"
    "%VSWHERE_EXE%" -prerelease -latest -find "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" > "!_TMP!" 2>nul
    set /p CMAKE_EXE=<"!_TMP!"
    del "!_TMP!" 2>nul
    if defined CMAKE_EXE (
        if not exist "!CMAKE_EXE!" set "CMAKE_EXE="
    )
)

if not defined CMAKE_EXE (
    for /d %%d in ("%ProgramFiles%\JetBrains\CLion*") do (
        if exist "%%d\bin\cmake\win\x64\bin\cmake.exe" (
            if not defined CMAKE_EXE set "CMAKE_EXE=%%d\bin\cmake\win\x64\bin\cmake.exe"
        )
    )
)

if not defined CMAKE_EXE (
    echo [ERROR] CMake not found. Install CMake or add it to PATH.
    exit /b 1
)
echo [OK] CMake: %CMAKE_EXE%
exit /b 0

:find_ninja
set "NINJA_EXE="

where ninja >nul 2>&1
if not errorlevel 1 (
    for /f "delims=" %%i in ('where ninja 2^>nul') do (
        if not defined NINJA_EXE set "NINJA_EXE=%%i"
    )
)

if not defined NINJA_EXE (
    set "_TMP=%TEMP%\sw_ninja.tmp"
    "%VSWHERE_EXE%" -prerelease -latest -find "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe" > "!_TMP!" 2>nul
    set /p NINJA_EXE=<"!_TMP!"
    del "!_TMP!" 2>nul
    if defined NINJA_EXE (
        if not exist "!NINJA_EXE!" set "NINJA_EXE="
    )
)

if not defined NINJA_EXE (
    for /d %%d in ("%ProgramFiles%\JetBrains\CLion*") do (
        if exist "%%d\bin\ninja\win\x64\ninja.exe" (
            if not defined NINJA_EXE set "NINJA_EXE=%%d\bin\ninja\win\x64\ninja.exe"
        )
    )
)

if not defined NINJA_EXE (
    echo [ERROR] Ninja not found. Install Ninja or add it to PATH.
    exit /b 1
)
echo [OK] Ninja: %NINJA_EXE%
exit /b 0

:find_qt
if defined QT_PREFIX_PATH (
    if exist "!QT_PREFIX_PATH!\lib\cmake\Qt6\Qt6Config.cmake" (
        echo [OK] Qt6:   !QT_PREFIX_PATH!  ^(QT_PREFIX_PATH^)
        exit /b 0
    )
    echo [WARN] QT_PREFIX_PATH set but Qt6 not found at: !QT_PREFIX_PATH!
)

set "QT_PREFIX_PATH="
if exist "C:\Qt" (
    for /f "delims=" %%d in ('dir /b /ad /o-n "C:\Qt\6.*" 2^>nul') do (
        if not defined QT_PREFIX_PATH (
            if exist "C:\Qt\%%d\msvc2022_64\lib\cmake\Qt6\Qt6Config.cmake" (
                set "QT_PREFIX_PATH=C:/Qt/%%d/msvc2022_64"
            )
        )
    )
)

if defined QT_PREFIX_PATH (
    echo [OK] Qt6:   !QT_PREFIX_PATH!  ^(auto-detected^)
    exit /b 0
)

echo [ERROR] Qt6 not found.
echo         Set QT_PREFIX_PATH to your Qt MSVC installation, e.g.:
echo           set QT_PREFIX_PATH=C:\Qt\6.8.0\msvc2022_64
exit /b 1

:elapsed
set "_s=%~1"
set "_e=%~2"
set /a "SH=(1%_s:~0,2% %% 100), SM=(1%_s:~3,2% %% 100), SS=(1%_s:~6,2% %% 100)"
set /a "EH=(1%_e:~0,2% %% 100), EM=(1%_e:~3,2% %% 100), ES=(1%_e:~6,2% %% 100)"
set /a "DS=ES-SS, DM=EM-SM, DH=EH-SH"
if !DS! lss 0 ( set /a "DS+=60" & set /a "DM-=1" )
if !DM! lss 0 ( set /a "DM+=60" & set /a "DH-=1" )
if !DH! lss 0   set /a "DH+=24"
if !DM! lss 10 ( set "DM=0!DM!" )
if !DS! lss 10 ( set "DS=0!DS!" )
if !DH! gtr 0 (
    set "ELAPSED=!DH!h !DM!m !DS!s"
) else if !DM! gtr 0 (
    set "DM_CLEAN=!DM!"
    for /f "tokens=* delims=0" %%n in ("!DM!") do if not "%%n"=="" set "DM_CLEAN=%%n"
    set "ELAPSED=!DM_CLEAN!m !DS!s"
) else (
    set "DS_CLEAN=!DS!"
    for /f "tokens=* delims=0" %%n in ("!DS!") do if not "%%n"=="" set "DS_CLEAN=%%n"
    set "ELAPSED=!DS_CLEAN!s"
)
exit /b 0
