import argparse
import sys
from pathlib import Path

from ruamel.yaml import YAML

yaml = YAML()

POLICY_CHROME = "chrome"
POLICY_BRAVE = "brave"
POLICY_EDGE = "edge"


METADATA = {
    POLICY_CHROME: {
        "registry": {
            "key": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome",
        },
    },
    POLICY_BRAVE: {
        "registry": {
            "key": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\BraveSoftware\Brave",
        },
    },
    POLICY_EDGE: {
        "registry": {
            "key": r"HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Edge",
        },
    },
}


def format_reg_value(value) -> str:
    if isinstance(value, bool):
        return f"dword:{'00000001' if value else '00000000'}"
    elif isinstance(value, int):
        return f"dword:{value:08x}"
    elif isinstance(value, list):
        return f'"{";".join(str(item) for item in value)}"'
    elif isinstance(value, str):
        return f'"{value}"'
    else:
        return f'"{str(value)}"'


def load_policies(path: str) -> dict:
    with open(path, "r") as fp:
        return yaml.load(fp.read())


def make_registry_config(policies: dict, metadata: dict) -> str:
    policies = policies.copy()
    content = ["Windows Registry Editor Version 5.00", ""]
    base_key = metadata["key"]
    extension_policies = {
        key: policies.pop(key)
        for key in [
            "ExtensionInstallForcelist",
            "ExtensionInstallAllowlist",
            "ExtensionInstallBlocklist",
        ]
        if key in policies
    }

    # Add the main key and regular policies
    content.append(f"[{base_key}]")
    for policy_name, policy_value in policies.items():
        if isinstance(policy_value, dict):
            # Handle nested policies by creating subkeys
            content.append("")
            content.append(f"[{base_key}\\{policy_name}]")
            for sub_name, sub_value in policy_value.items():
                content.append(f'"{sub_name}"={format_reg_value(sub_value)}')
        else:
            # Handle direct policy values
            content.append(f'"{policy_name}"={format_reg_value(policy_value)}')

    # Add extension policies at the end
    for policy_name, extensions in extension_policies.items():
        if extensions:  # Only create key if there are extensions
            content.append("")
            content.append(f"[{base_key}\\{policy_name}]")
            for i, ext in enumerate(extensions, 1):
                content.append(f'"{i}"="{ext}"')

    # Join all lines with Windows-style line endings
    return "\r\n".join(content)


def write_reg_config(path: str, policy_content: dict, metadata: dict):
    try:
        reg_path = Path(path)
        reg_path.parent.mkdir(parents=True, exist_ok=True)
        conf = make_registry_config(policy_content, metadata)
        with reg_path.open("w") as fp:
            fp.write(conf)
    except Exception as e:
        print(f"Error: {e}")


def main():
    """Generate Windows registry files for browser policies"""
    parser = argparse.ArgumentParser(
        description="Generate Windows registry files for browser policies from a YAML file."
    )
    parser.add_argument(
        "-f",
        "--policy-file",
        default="policies.yaml",
        help="Path to the YAML policy file (default: policies.yaml)",
    )
    args = parser.parse_args()

    print("Using policy file:", args.policy_file)

    try:
        policies = load_policies(args.policy_file)
        for pname in [POLICY_CHROME, POLICY_BRAVE, POLICY_EDGE]:
            print(f"Generating Windows registry for '{pname}' ({len(policies[pname])} rules)")
            write_reg_config(
                f"./created/windows_chromium/{pname}.reg",
                policies[pname],
                METADATA[pname]["registry"],
            )
        print("\nRegistry files created successfully in ./created/windows_chromium/")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()