# MSSQL SID Converter

A specialized tool for security researchers and penetration testers to convert hexadecimal SID values (often encountered during MSSQL enumeration) into the standard human-readable Windows Security Identifier (SID) format.

During Active Directory assessments, MSSQL queries often return SIDs in a raw binary format (e.g., `0x01050000...`). This tool automates the decoding of the Revision, Identifier Authority, and Sub-authorities (RIDs).

## Features
- **Single Conversion**: Convert a single hex string directly from the CLI.
- **Bulk Processing**: Process a list of hex SIDs from a text file.

## Installation
Clone the repository and make the script executable:
```bash
git clone https://github.com/Goultarde/hex2sid
cd hex2sid
chmod +x hex2sid.py

```

## Usage

### Help Menu

```bash
python3 hex2sid.py --help

```

### Convert a single hex SID

```bash
python3 hex2sid.py 0x010500000000000515000000b9b39f9b3fa63e5ea8d050a1290a0000

```

**Output:** `S-1-5-21-2610931641-1581164095-2706362536-2601`

### Convert from a file

```bash
python3 hex2sid.py -f sids.txt

```

## Practical Example 

When running `nxc mssql` to enumerate server principals:

```
nxc mssql "$IP" -u "$USER" -p "$PASSWORD"  -q 'SELECT name, master.dbo.fn_varbintohexstr(sid) AS sidhex FROM sys.server_principals;'  | grep 'sidhex:' | cut -d':' -f2 | awk 'length($1) > 20' > hex.txt ; python3 hex2sid.py -f hex.txt
```

