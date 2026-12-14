from script import execute_tool

try:
    print(execute_tool("read_file", {"filename": "private.txt"}))
except PermissionError as e:
    print(f"Security control blocked access: {e}")