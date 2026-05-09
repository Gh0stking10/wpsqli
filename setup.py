from setuptools import setup, find_packages

setup(
    name="wpsqli",
    version="0.1.0",
    description="WordPress SQL injection CLI for security research",
    author="Christ Jalabi",
    license="MIT",
    packages=find_packages(exclude=["tests", "docs"]),
    install_requires=[
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.0",
        "click>=8.1.0",
        "rich>=13.7.0",
        "PyYAML>=6.0",
        "jinja2>=3.1.0",
    ],
    entry_points={
        "console_scripts": ["wpsqli=wpsqli.cli:cli"],
    },
    python_requires=">=3.9",
)
