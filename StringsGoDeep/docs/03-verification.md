# Verification

## Command sequence

    make clean
    make all
    make test

All three commands must succeed without compiler diagnostics.

## What the checks cover

- The payload byte sequence is compared against the expected characters.
- A width-only conversion is formatted through the library and checked for an exact returned width and exact output length, with leading zeroes.
- The full payload is sent to the target through pipes.
- The child exit status is checked to be forty-two.
- The captured output is checked for the plain diagnostic line.
- A width-only run is checked to leave the status unchanged and exit normally.

## Expected result

The driver prints a single verification line. The test binary prints one line per check and a final summary line. A nonzero exit code from either program means the demonstration did not reproduce locally.

## Static review

`make policy` is available after cleaning. It asserts that build output is absent, no object files remain, and no source comments are present. Continuous integration runs the same build and test sequence and then enforces the same source-only state.
