import os, runpy, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
runpy.run_module("watchman", run_name="__main__", alter_sys=False)
