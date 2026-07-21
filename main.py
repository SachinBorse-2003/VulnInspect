import argparse

def main():
    parser =  argparse.ArgumentParser(
        prog="vulninspect",
        description="VulnInspect - CLI vulnerability assessment tool",
    )

    parser.add_argument("target", nargs=1, help="Target URL or IP address to scan for vulnerabilities")
    args= parser.parse_args()
    print("VulnInspect - Scanning target:", args.target or "None yet")

if __name__ == "__main__":
    main()
    