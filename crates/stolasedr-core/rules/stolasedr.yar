/*
    StolasEDR built-in YARA rules.

    Written for StolasEDR and distributed under the project license.
    Every rule carries a `score` (10 = report on its own, lower values only
    count together with other matches) and a short `description`.

    Rules aim for low false positives on ordinary web servers: they combine
    several indicators instead of flagging single functions.
*/

// --- PHP web shells ---------------------------------------------------------

rule STOLAS_PHP_Webshell_Request_Exec
{
    meta:
        description = "PHP code executes data taken directly from the HTTP request"
        score = 10
    strings:
        $php = "<?" ascii
        $exec = /(^|[^A-Za-z0-9_$>:\\])(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*@?\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[/ nocase
    condition:
        $php and $exec
}

rule STOLAS_PHP_Webshell_Encoded_Eval
{
    meta:
        description = "PHP code evaluates a decoded or decompressed payload"
        score = 10
    strings:
        $php = "<?" ascii
        $e1 = /(^|[^A-Za-z0-9_$>:\\])eval\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(/ nocase
        $e2 = /(^|[^A-Za-z0-9_$>:\\])assert\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/ nocase
    condition:
        $php and any of ($e*)
}

rule STOLAS_PHP_Webshell_Known_Families
{
    meta:
        description = "Markers of well-known PHP web shell families (WSO, b374k, c99, r57, ALFA, IndoXploit)"
        score = 10
    strings:
        $wso1 = "FilesMan" ascii
        $wso2 = "WSOsetcookie" ascii
        $wso3 = "wso_version" ascii
        $b374k = "b374k" ascii nocase
        $c99 = "c99shell" ascii nocase
        $r57 = "r57shell" ascii nocase
        $alfa1 = "ALFA_DATA" ascii
        $alfa2 = "alfacgiapi" ascii
        $indo = "IndoXploit" ascii nocase
        $p0wny = "p0wny@shell" ascii
        $mini = "0byt3m1n1" ascii
    condition:
        any of them
}

rule STOLAS_PHP_Webshell_Variable_Function_From_Request
{
    meta:
        description = "PHP calls a function whose name comes from the request"
        score = 10
    strings:
        $php = "<?" ascii
        $call = /\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['"]?[\w-]{1,32}['"]?\s*\]\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
    condition:
        $php and $call
}

rule STOLAS_PHP_Uploader
{
    meta:
        description = "Minimal file uploader without any checks, typical for dropped backdoors"
        score = 6
    strings:
        $php = "<?" ascii
        $move = "move_uploaded_file" ascii nocase
        $files = "$_FILES" ascii
        $form = /<form[^>]{0,200}enctype=["']multipart\/form-data/ nocase
    condition:
        $php and $move and $files and $form and filesize < 4KB
}

rule STOLAS_PHP_Obfuscated_Globals
{
    meta:
        description = "PHP code built from long chains of character codes or hex escapes"
        score = 5
    strings:
        $php = "<?" ascii
        $chr = /chr\(\d{2,3}\)\.chr\(\d{2,3}\)\.chr\(\d{2,3}\)\.chr\(\d{2,3}\)\.chr\(\d{2,3}\)/ nocase
        $hex = /(\\x[0-9a-fA-F]{2}){40}/
        $globals = /\$GLOBALS\[['"][^'"]{1,40}['"]\]\[\d+\]\(/
    condition:
        $php and any of ($chr, $hex, $globals)
}

// --- Crypto miners ----------------------------------------------------------

rule STOLAS_Miner_XMRig
{
    meta:
        description = "XMRig crypto miner binary or configuration"
        score = 10
    strings:
        $s1 = "xmrig" ascii nocase
        $s2 = "donate-level" ascii
        $s3 = "randomx" ascii nocase
        $s4 = "stratum+tcp://" ascii
        $s5 = "stratum+ssl://" ascii
        $s6 = "cryptonight" ascii nocase
        $s7 = "\"algo\":" ascii
        $s8 = "nicehash" ascii nocase
    condition:
        3 of them
}

rule STOLAS_Miner_Kinsing
{
    meta:
        description = "Kinsing / kdevtmpfsi malware (miner dropper)"
        score = 10
    strings:
        $k1 = "kinsing" ascii
        $k2 = "kdevtmpfsi" ascii
        $k3 = "/tmp/kdevtmpfsi" ascii
    condition:
        any of them
}

// --- Backdoors, bots and reverse shells ---------------------------------------

rule STOLAS_Reverse_Shell_Script
{
    meta:
        description = "Script opens an interactive shell over a network connection"
        score = 10
    strings:
        $bash = /(ba)?sh\s+-i\s*[>&0-9 ]*\/dev\/(tcp|udp)\// ascii
        $nc = /\b(nc|ncat|netcat)\b[^\n]{0,80}\s-[ec]\s+\/?(bin\/)?(ba)?sh\b/ ascii
        $py = /socket\.socket\([^)]{0,80}\)[\s\S]{0,300}(pty\.spawn|os\.dup2)/ ascii
        $perl = /use\s+Socket[\s\S]{0,300}exec\s*\(?\s*["']\/bin\/(ba)?sh/ ascii
        $php = /fsockopen\s*\([^)]{0,120}\)[\s\S]{0,300}(proc_open|shell_exec|system)\s*\(\s*["']\/bin\/(ba)?sh/ nocase
    condition:
        any of them
}

rule STOLAS_IRC_Bot
{
    meta:
        description = "IRC-controlled bot (Tsunami/Kaiten style)"
        score = 10
    strings:
        $irc1 = "PRIVMSG" ascii
        $irc2 = "NICK " ascii
        $irc3 = "JOIN #" ascii
        $cmd1 = "udpflood" ascii nocase
        $cmd2 = "synflood" ascii nocase
        $cmd3 = "tcpflood" ascii nocase
        $cmd4 = "killall" ascii
        $cmd5 = "getspoof" ascii nocase
    condition:
        all of ($irc*) and 2 of ($cmd*)
}

rule STOLAS_Mirai_Like
{
    meta:
        description = "Mirai-like IoT botnet binary"
        score = 10
    strings:
        $m1 = "/bin/busybox" ascii
        $m2 = "MIRAI" ascii
        $m3 = "/dev/watchdog" ascii
        $m4 = "LCOGQGPTGP" ascii
        $m5 = "attack_" ascii
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule STOLAS_Downloader_Pipe_To_Shell
{
    meta:
        description = "Downloads a script and executes it while hiding traces"
        score = 6
    strings:
        $dl = /(curl|wget)\b[^\n|;]{0,200}\|\s*(ba)?sh\b/ ascii
        $hide1 = "history -c" ascii
        $hide2 = "/dev/null 2>&1 &" ascii
        $hide3 = "chattr +i" ascii
        $hide4 = "crontab -r" ascii
        $kill = /pkill\s+-9\s+-f\s+["']?(xmr|kdevtmpfsi|kinsing)/ ascii
    condition:
        $dl and (2 of ($hide*) or $kill)
}

// --- Ransomware ---------------------------------------------------------------

rule STOLAS_Ransom_Note
{
    meta:
        description = "Ransom note text"
        score = 10
    strings:
        $t1 = "your files have been encrypted" ascii wide nocase
        $t2 = "all your files are encrypted" ascii wide nocase
        $t3 = "to decrypt your files" ascii wide nocase
        $t4 = "decryption key" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = "monero" ascii wide nocase
        $pay3 = ".onion" ascii wide nocase
        $pay4 = "tox id" ascii wide nocase
    condition:
        filesize < 64KB and 2 of ($t*) and any of ($pay*)
}

rule STOLAS_Linux_Ransomware_Binary
{
    meta:
        description = "Linux ELF binary with ransomware traits (encryption, notes, VM/backup sabotage)"
        score = 10
    strings:
        $n1 = "README" ascii
        $n2 = "decrypt" ascii nocase
        $n3 = ".onion" ascii
        $e1 = "esxcli vm process kill" ascii
        $e2 = "vim-cmd vmsvc" ascii
        $e3 = "ChaCha20" ascii
        $e4 = "curve25519" ascii nocase
        $e5 = "--path" ascii
    condition:
        uint32(0) == 0x464c457f and all of ($n*) and 2 of ($e*)
}
