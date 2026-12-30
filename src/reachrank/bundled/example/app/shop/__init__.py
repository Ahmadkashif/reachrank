"""A made-up shop. It reads orders, and never opens an archive."""
import tinyparse


def read_order(text):
    return tinyparse.Reader().read(text)
