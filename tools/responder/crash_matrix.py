import sys
import unittest

from test_a2a_responder import ResponderTests


def main():
    names = unittest.defaultTestLoader.getTestCaseNames(ResponderTests)
    cases = unittest.TestSuite(ResponderTests(name) for name in names if name.startswith("test_crash_"))
    return not unittest.TextTestRunner(verbosity=2).run(cases).wasSuccessful()


if __name__ == "__main__":
    sys.exit(main())
