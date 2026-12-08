
from modules.account_blocker import block_user

# User ID 1 belongs to admin1
result = block_user(1)

if result:
    print("TEST PASSED: Account blocking successful.")
else:
    print("TEST FAILED: Account was not blocked.")
