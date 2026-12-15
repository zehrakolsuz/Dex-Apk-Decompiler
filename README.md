# DEX / APK Decompiler

A small Python tool that opens Android APK files and turns the Dalvik bytecode inside the DEX files into simple, Java-like pseudo code.

I built it to understand how DEX files are structured while learning mobile reverse engineering. It is not a replacement for JADX, but it shows step by step what happens inside a decompiler.

## Features

- Unpacks the APK with `apktool` and finds all `classes*.dex` files
- Parses the DEX header and the string, type, field, method and class tables
- Translates common Dalvik opcodes into readable lines
- Writes one output file per DEX file

## Requirements

- Python 3.8 or newer
- [apktool](https://apktool.org/) installed and available in your `PATH`
- Python packages from `requirements.txt` (only `colorama`)

## Installation

```bash
git clone https://github.com/zehrakolsuz/Dex-Apk-Decompiler.git
cd Dex-Apk-Decompiler
pip install -r requirements.txt
```

## Usage

Decompile a whole APK:

```bash
python3 apk_decompiler.py --input path/to/app.apk --output output
```

Or work on a single DEX file you already have:

```bash
python3 dexdecompiler.py --input path/to/classes.dex --output output
```

| Option | Description | Required |
|--------|-------------|----------|
| `--input` | APK (or DEX) file to analyze | yes |
| `--output` | Folder for the results (default: `output`) | no |

The results are saved as `output/decompiled_classes.dex.txt` (one file for each DEX).

## How it works

1. `apktool d -s` unpacks the APK and keeps the original DEX files.
2. The DEX header is read to find where each table starts.
3. Strings, types, fields, methods and classes are parsed.
4. For every class, the bytecode is read and each opcode is mapped to a short line of pseudo code.

Example output:

```java
Class: Lcom/example/MyActivity;
{
  v0 = "Hello";
  v1 = v0;
  if (v1 != 0) goto label_10;
  return;
}
```

## Supported opcodes

- `move`, `return`, `const`, `goto`, `if-*`
- `invoke-virtual`, `invoke-static`, `invoke-direct` and others
- `iget`, `iput`, `sget`, `sput`
- arithmetic like `add-int`, `sub-int`, `mul-int`
- `new-instance`, `new-array`, `cmp`, `monitor-enter`, `throw`

Not every opcode is supported. Unknown or complex ones are written as comments (for example `// Unknown opcode`).

## Common errors

| Error | What it means |
|-------|---------------|
| `apktool not found` | apktool is not installed or not in your `PATH` |
| DEX parse error | The DEX file is broken or uses a format the tool doesn't know |
| Unexpected error | The tool hit an opcode or case it can't handle yet |

## Disclaimer

Only analyze apps that you own or have permission to test.

## License

MIT, see [LICENSE](LICENSE).
