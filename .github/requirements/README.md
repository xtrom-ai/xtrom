# CI tool locks

Each `*.in` names one tool at a pinned version; `*.txt` is its full lock with hashes, for the Linux runner:

    uv pip compile --python-platform x86_64-manylinux_2_28 --python-version 3.12 --generate-hashes --no-header \
      --output-file <name>.txt <name>.in

Workflows install with `pip install --require-hashes -r .github/requirements/<name>.txt`, so a changed or
substituted package fails the install. Dependabot updates them. Xtrom's other repository installs the same locks.
