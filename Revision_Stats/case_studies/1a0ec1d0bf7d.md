# Case study `1a0ec1d0bf7d349f652c17c7b3166adcf2919810bbf1eeccf724cc76b7d03043`

- **Ground truth**: malware; valid PE: True
- **Size** 171008 B; sections: .text(H=7.8795), .vars4(H=0.4332), .vptr4(H=0.3739), .data(H=6.0127), .rsrc(H=7.8207), .reloc(H=5.9401)
- **Packer**: none detected; DLL: False; subsystem: 2
- **Imports**: 2 DLLs, 20 APIs: USER32.dll, KERNEL32.dll
- **Import table by behaviour**: file_ops: FindNextFileA

## What the binary does (full IDA export)
Total functions: 10; user-defined functions with behaviour-relevant API use: 3

| Function | EA | depth | callers | behaviours |
|---|---|---|---|---|
| sub_402798 | 0x402798 | 1 | 1 | file_ops: FindNextFileA |
| sub_405399 | 0x405399 | 1 | 2 | file_ops: FindNextFileA |
| sub_40A47A | 0x40a47a | 2 | 1 | file_ops: FindNextFileA |

## What each prompt contained vs. what the models answered
| Model | Config | Verdict | Sus. funcs visible | Sus. APIs visible (any part of prompt) |
|---|---|---|---|---|
| claude | full | YES (0.88) | 3/3 | 1/1 |
| claude | no_hash | YES (0.88) | 3/3 | 1/1 |
| claude | no_hash_imports | YES (0.85) | 3/3 | 1/1 |
| claude | no_hash_cfgs | YES (0.88) | 3/3 | 1/1 |
| gemini | full | YES (1.0) | 3/3 | 1/1 |
| gemini | no_hash | YES (1.0) | 3/3 | 1/1 |
| gemini | no_hash_imports | YES (0.98) | 3/3 | 1/1 |
| gemini | no_hash_cfgs | YES (1.0) | 3/3 | 1/1 |
| gpt | full | YES (0.9) | 3/3 | 1/1 |
| gpt | no_hash | NO (0.96) | 3/3 | 1/1 |
| gpt | no_hash_imports | NO (0.95) | 3/3 | 1/1 |
| gpt | no_hash_cfgs | YES (0.86) | 3/3 | 1/1 |

Prompt sizes (chars): full=41,028, no_hash=40,995, no_hash_imports=39,046, no_hash_cfgs=37,876

## Model reports (YES verdicts only; NO verdicts have no stored rationale)
**claude / full**: **Type**: Trojan / Dropper (likely malware masquerading as LogMeIn Hamachi client) - **Behaviour**: PE file claims to be "Hamachi Client" (LogMeIn Inc.) with original filename `hamachi-2-ui.exe`, but the import table is extremely minimal and atypical for a real network client (only 3 USER32 + 17 KERNEL32 functions, no networking, no GUI framework imports). The `.text` section has very high entropy (7.88) indicating packed/encrypted code, and the `.rsrc` section (7.82 entropy, ~145KB) likely hides an embedded payload. Decompiled functions show obfuscated control flow with junk counter loops (`for i=0..0x1E`) wrapping single API calls — a classic obfuscation/anti-analysis pattern. The exported function `?CloseWindowStationCloseWi` simply returns 1 (decoy export). Strings contain many random-looking identifiers (`MQA4_4E2X_IB`, `XJF_B781M`, etc.) used as junk arguments to API calls, and obf

**gemini / full**: **Type**: Trojan / Loader * **Behaviour**: The binary is a packed Trojan loader masquerading as a legitimate LogMeIn Hamachi client. It contains an encrypted payload within its high-entropy sections. During execution, it parses its own PE header in memory (as seen in `sub_4026A6` where it calculates offsets to `e_lfanew` and `SizeOfHeaders`) to locate and decrypt the payload before executing it. * **Persistence**: Not explicitly observed in the analyzed code snippets, but typically handled by the decrypted payload once injected or dropped. * **Evasion**:    * **Masquerading**: Spoofs metadata of a legitimate LogMeIn Hamachi client.   * **String Obfuscation**: Obfuscates version information strings using a Caesar cipher (ROT-1 shift, e.g., `"GjmfEftdsjqujpo"` decrypts to `"FileDescription"` and `"Ibnbdij!Dmjfou!Bqqmjdbujpo"` decrypts to `"Hamachi Client Application"`).   * **Anti-Emulatio

**gpt / full**: **Type**: Trojan / masqueraded app - **Behaviour**: Fake Hamachi metadata. Obfuscated code. FS ops: temp/path/dir/find attrs. Atom/locale/codepage abuse. Possible dropper/loader logic. - **Persistence**: Not proven static. Dir creation/resource use suggests staging only. - **Evasion**: High entropy `.text`/`.rsrc`, bogus imports, junk strings, opaque predicates, misleading export `?CloseWindowStationCloseWi`, fake LogMeIn version info. - **Indicators**:   - SHA256: `1a0ec1d0bf7d349f652c17c7b3166adcf2919810bbf1eeccf724cc76b7d03043`   - Fake path: `E:\Install Path\SendSMS\Main\SubFolder\Includes\InfoApp`   - Fake product: `Hamachi Client`, `hamachi-2-ui.exe`, `LogMeIn Inc/`   - Susp strings: `SymbolicExe`, `yuytiytutrghtrhjytjytuj`, `fghygfujyhgkjhkljh`, `BTgpIifGLozEYBRUeaDSgNEsVApcoNmQgnEttgzb`   - Susp APIs: `CreateDirectoryA`, `GetTempFileNameW`, `FindNextFileA`, `OpenFileMappingA`, `A


## Suggested IDA follow-up
Open the `.i64` next to the reversed JSON and inspect, in order: `sub_402798` (0x402798), `sub_405399` (0x405399), `sub_40A47A` (0x40a47a). Record the decisive behaviour and whether it was visible to the model (table above).

## Analyst conclusion (fill in)
- Actual behaviour:
- Why the model failed:
- Failure code (C1–C8):
