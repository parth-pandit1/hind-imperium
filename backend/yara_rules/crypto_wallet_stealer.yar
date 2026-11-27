rule crypto_wallet_stealer {
    meta:
        description = "Detects targeting of cryptocurrency wallet files and extensions"
        severity = "high"
        author = "Hind Imperium"
        category = "stealer"
    strings:
        $wal1 = "wallet.dat" nocase
        $wal2 = "nkbihfbeogaeaoehlefnkodbefgpgknn" nocase // MetaMask Chrome ID
        $wal3 = "exodus.wallet" nocase
        $wal4 = "Electrum\\wallets" nocase
    condition:
        any of ($wal1, $wal2, $wal3, $wal4)
}
