#!/usr/bin/env python3
import struct
import argparse
import sys
import os

def hex_to_sid(hex_str):
    """Convertit une chaîne hexadécimale en SID Windows formaté."""
    try:
        # Nettoyage de la chaîne
        hex_str = hex_str.strip().lower()
        if hex_str.startswith('0x'):
            hex_str = hex_str[2:]
        
        data = bytes.fromhex(hex_str)
        
        if len(data) < 8:
            return "Erreur : Données trop courtes"

        revision = data[0]
        sub_authority_count = data[1]
        # L'autorité est sur 6 octets (big-endian)
        identifier_authority = struct.unpack('>Q', b'\x00\x00' + data[2:8])[0]
        
        sub_authorities = []
        for i in range(sub_authority_count):
            start = 8 + (i * 4)
            end = start + 4
            # Les sous-autorités sont sur 4 octets (little-endian)
            sub_authorities.append(struct.unpack('<I', data[start:end])[0])
            
        return f"S-{revision}-{identifier_authority}-" + "-".join(map(str, sub_authorities))
    except Exception as e:
        return f"Erreur de conversion : {str(e)}"

def main():
    parser = argparse.ArgumentParser(
        description="Convertisseur de SID hexadécimal MSSQL vers format lisible (S-1-5-...)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Exemples:
  python3 sid_converter.py 0x010500000000000515000000b9b39f9b3fa63e5ea8d050a1290a0000
  python3 sid_converter.py -f liste_hex.txt
        """
    )
    
    parser.add_argument("hex_string", nargs='?', help="La valeur hexadécimale du SID (commençant par 0x ou non)")
    parser.add_argument("-f", "--file", help="Fichier contenant une liste de valeurs hexadécimales (une par ligne)")

    args = parser.parse_args()

    # Cas 1 : Lecture depuis un fichier
    if args.file:
        if not os.path.exists(args.file):
            print(f"[-] Erreur : Le fichier '{args.file}' est introuvable.")
            sys.exit(1)
        
        with open(args.file, 'r') as f:
            for line in f:
                h = line.strip()
                if h:
                    print(f"{h} -> {hex_to_sid(h)}")

    # Cas 2 : Argument direct
    elif args.hex_string:
        print(hex_to_sid(args.hex_string))

    # Cas 3 : Rien n'est fourni
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
