# Deviation: how the recovery copy and the backup reach the owner's Mac

Date: 29 December 2026. Code: `59b25214c0e2e0e57ac8d1f709496a68c3ca447c`, unchanged. No check of the code is switched off.

**What CR-0087 clause 11 asks for.** A transfer by SSH, started from the Mac, with clipboard and folder redirection of Remote Desktop off.

**What is so.** The paid computer (DESKTOP-OTPPC3L) stands in another country than the owner and the Mac, and shares no network with it. The owner reaches it with TeamViewer, not with Remote Desktop as was said on 28 December. The passphrases of the two volumes and the provider key were typed over TeamViewer.

**What is done instead.** Both files are made on the paid computer with the unchanged commands of `tools/data_protection_job.py`: sealed, and tried there with these two files alone (`recovery-demo`). TeamViewer's file transfer carries them to the Mac. The Mac compares the SHA-256 digests with the ones that the try-out names, and only then the owner signs. Afterwards the files are deleted on the paid computer. The new recovery passphrase is typed over TeamViewer.

**What is not met.** The SSH transfer, the one-time host key and password, and the comparison of the fingerprint. The files do not come back from the Mac for the try-out; equal digests take the place of that. TeamViewer's own encryption was not examined. Who controls the owner's TeamViewer controls the paid computer.

**Decision of the owner**, 29 December 2026, 05:55 UTC: "forgot about these transfer part. we are not making very secret product. only we have to ensure working. doesn't mattar where the data is copied. focus on working and testing part in place of where backup is getting taken and how"

And 06:01 UTC: "now make a rule. for paid and free no need to care about backup and file transfer securing file. only api and llm access limitation (means product internal security required. we have to speed up the things not slow down. and need to ensure the product tested well"

The owner accepts this risk for phase 1. The external reviewer has not yet judged it; it is named in the next package. CR-0106 makes this rule for the next version.
