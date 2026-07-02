#!/usr/bin/env python3
"""Deepan's Cyber Agent - Entry Point"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run import Agent
if __name__ == "__main__":
    Agent().run()
