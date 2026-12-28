"""Name the one kind of machine the compiled programs run on: macOS 11 or later, on Apple silicon."""
from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel


class Wheel(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        return "py3", "none", "macosx_11_0_arm64"


setup(cmdclass={"bdist_wheel": Wheel})
