# 只从本机 Windows Hello 获取当次结果，不接受外部批准文件。
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$verifier = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
$resultType = [Windows.Security.Credentials.UI.UserConsentVerificationResult,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
$method = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and $_.GetGenericArguments().Count -eq 1
} | Select-Object -First 1
if ($args.Count -eq 1 -and $args[0] -eq 'CheckAvailability') {
    $availability = [Windows.Security.Credentials.UI.UserConsentVerifierAvailability,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
    $check = $method.MakeGenericMethod($availability).Invoke($null, @($verifier::CheckAvailabilityAsync()))
    Write-Output $check.GetAwaiter().GetResult()
    exit 0
}
if ($args.Count -ne 1 -or $args[0] -cnotmatch '^(delete|isolate|git-remove|unprotect) [a-f0-9]{64}$') { exit 1 }
$operation = $verifier::RequestVerificationAsync($args[0])
$task = $method.MakeGenericMethod($resultType).Invoke($null, @($operation))
if ($task.GetAwaiter().GetResult() -ne $resultType::Verified) { exit 1 }
Write-Output 'Verified'
