rule keylogger_keystroke_hook {
    meta:
        description = "Detects keyboard hook and keystroke polling APIs"
        severity = "medium"
        author = "Hind Imperium"
        category = "spyware"
    strings:
        $async_key = "GetAsyncKeyState" ascii
        $key_state = "GetKeyboardState" ascii
        $hook_ex = "SetWindowsHookEx" ascii
    condition:
        2 of ($async_key, $key_state, $hook_ex)
}
