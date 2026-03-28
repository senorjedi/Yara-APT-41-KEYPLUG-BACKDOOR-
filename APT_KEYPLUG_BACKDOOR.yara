rule APT_KEYPLUG_BACKDOOR {
meta: 
description = “APT KeyPlug for linux and windows”
author = “Sean Allen”
reference = “https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2023-042/, https://attack.mitre.org/groups/G0096/, https://github.com/Neo23x0/signature-base/blob/master/yara/apt_apt41.yar”
date = “03/23/2026”
hash1= “e024ccc4c72eb5813cc2b6db7975e4750337a1cc619d7339b21fdbb32d93fd85”
hash2= “39c8a31dee11093810c7b142b4fe8770e8c8d1b3c09749a2888ecc32d24f4d09”
hash3= “006e096f82e9f2bb3bb3f4fd4885a81b426b425b2b7a7bfd90b4b65d44ab5e7e”
hash4= “9a94070f547f8e517bcf4dabfd36a7f2b83bb9e0eae6e4685cc233b07b0a2897”
hash5= “2345c426c584ec12f7a2106a52ce8ac4aeb144476d1a4e4b78c10addfddef920”
hash6= “f4474dcbfaf8570fa4bcdd4151d53516664ef5cb7f21f3b4520f791626fdc441”
hash7= “a1398dd8cec06c07a33b94e9d59d38313efcce927cc27425ade48dba48c3345f”
hash8= “a6ead353dd7338b7ae518255289993f7cca70bdeceaf31004ec0b8a1036378d3”
hash9= “5921d1686f9f4b6d26ac353cfce3e85e57906311a80806903c9b40f85429b225”
hash10= “83ef976a3c3ca9fcd438eabc9b935ca5d46a3fb00e2276ce4061908339de43ec”
hash11= “4ffc7f65e16ce59ff9e6a504f88e0cf56b225c0eb2cf8ec578b3e9d40d9bd898”

strings:
$body_1 = “ACTIVE THREAT DETECTED!”
$body_2 = “USEAGE IS KEYLOG!”
$body_3 = “RESPOND QUICKLY”

$a_1 = “154.31.217.200:8443”
$a_2 = “103.226.155.96:1443”
$a_3 = “103.226.155.96”
$a_4 = “193.200.149.195:80”
$a_5 = “202.79.173.228:8081”
$a_6 = “43.229.155.38:8443”

$d_1 = "down-flash.com" ascii wide nocase
$d_2 = "linux.down-flash" ascii wide nocase
$d_3 = "chrome.down-flash" ascii wide nocase
$d_4 = "google-au.ga" ascii wide nocase
$d_5 = "static.tcplog.com" ascii wide nocase

$p_1 = "WSS://" ascii wide nocase
$p_2 = "TCP://" ascii wide nocase

$f_1 = "update.so" ascii
$f_2 = "update.sh" ascii
$f_3 = "dns_x64.old" ascii
$f_4 = "host_UDP_53_win_x64.dll" ascii
$f_5 = "alibaba.exe" ascii

Condition:
Filesize < 10MB and  (
Any of ($a*) OR 
Any of ($d*) OR 
Any of ($p*) OR 
Any of ($f*))
}
