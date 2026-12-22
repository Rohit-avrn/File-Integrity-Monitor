from baseline_protection import verify_signature

result = verify_signature()

if result is False:
    print("TEST PASSED: Tampering was detected!")
else:
    print("TEST FAILED: Tampered baseline was accepted!")