# UnifiedConsent UAC Bypass

An example UAC bypass of an WNF triggered task based UAC bypass. This bypass uses the UnifiedConsentSyncTask (\Microsoft\Windows\ConsentUX\UnifiedConsent\UnifiedConsentSyncTask) and forces DLL side-loading via SystemRoot environment variable. The task searches for unifiedconsent.dll and loads this file in an elevated context. This bypass is always notify compatible and works for Windows client versions since Windows 10 21H2.

    Usage: UnifiedConsent_UAC_Bypass.exe [bypass|cleanup|kill] [dll path]
    
    Example: UnifiedConsent_UAC_Bypass.exe bypass startcmd.dll

![UnifiedConsent_UAC_Bypass.exe bypasses UAC on highest setting](win11_uac_bypass_unicon.png)
