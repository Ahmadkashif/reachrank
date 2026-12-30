"""A made-up package with two unsafe functions."""


class Reader:
    def read(self, text):
        return [self.field(part) for part in text.split(";")]

    def field(self, part):
        return part.strip()


def load_macro(text):
    return eval(text)
