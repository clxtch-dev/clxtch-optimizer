@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1

where git.exe >nul 2>&1
if errorlevel 1 goto missing
if not exist ".git" (
    git init -b main
    if errorlevel 1 goto failed
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$branch = git symbolic-ref --quiet --short HEAD; if ($LASTEXITCODE -eq 0 -and $branch -ceq 'main') { exit 0 }; exit 1"
if errorlevel 1 goto wrong_branch
git add .
if errorlevel 1 goto failed
git diff --cached --quiet
if errorlevel 2 goto failed
if errorlevel 1 (
    git commit -m "Update clxtch Optimizer source"
    if errorlevel 1 goto failed
)
git rev-parse --verify HEAD >nul 2>&1
if errorlevel 1 goto failed

git remote get-url origin >nul 2>&1
if not errorlevel 1 goto push
where gh.exe >nul 2>&1
if errorlevel 1 goto manual
gh auth status --hostname github.com >nul 2>&1
if errorlevel 1 goto manual
gh repo create clxtch-optimizer --public --source=. --remote=origin --push
if not errorlevel 1 goto done
git remote get-url origin >nul 2>&1
if not errorlevel 1 goto push

:manual
set "CLXTCH_GITHUB_URL="
echo Create an empty GitHub repository named clxtch-optimizer.
set /p "CLXTCH_GITHUB_URL=Paste https://github.com/USERNAME/clxtch-optimizer.git: "
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if ($env:CLXTCH_GITHUB_URL -cmatch '\Ahttps://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/clxtch-optimizer\.git\z') { exit 0 }; exit 1"
if errorlevel 1 goto invalid
git remote add origin "%CLXTCH_GITHUB_URL%"
if errorlevel 1 goto failed

:push
git push -u origin main
if errorlevel 1 goto failed

:done
echo Published main to origin.
git remote -v
popd
pause
exit /b 0

:missing
echo Git for Windows is required.
goto failed
:wrong_branch
echo The current branch must be main to run this publication script.
goto failed
:invalid
echo Enter the HTTPS URL for your empty clxtch-optimizer repository.
:failed
echo Publication failed. Review the output above.
popd
pause
exit /b 1
