Version 2.3.0 In progress
* orbprofile, ETM4 cycle accurate trace: the cycles were far too high (the decoder kept a running total and the profiler added the total again at every packet; a packet that says the count is not known was added as well), found on the first run with a real board; the count of raw bytes in the -v 2 report wrapped at 4 GB
* orbprofile, ETM4: decoding about three times as fast on Windows and 2.3 times on Linux (a Cortex-M7 at 480 MHz with a 120 MHz trace clock, branch storm: 55 -> 168 MB/s on the PC it was developed for; 50 -> 116 MB/s on a Linux machine). The ETM4 decoder takes the common packets (atoms in formats 1 to 3, exact match, short and 32 bit addresses) straight from the buffer; orbprofile accounts an atom with its whole stretch of instructions in one step and has short ways for messages that are only atoms or only an address; call records of an indirect call that goes to several places are found without the hash table; Orbflow frames are unpacked a run of bytes at a time. Results are unchanged
* Decoders on Windows: the fast paths (ETM3.5 and ETM4) and the switch that leaves the debug text out were never active, because the standard reporter was recognised by its address, which is another one seen through the DLL; TRACEDecoderInit takes NULL for it now
* Windows, -f: a read from a file is waited for (it was given up after the caller's timeout, 1 ms in orbprofile, and started again); a read that completed at once did not move the read position on
* orbmortem, ETM4 -r: bytes of a step that arrive after it was shown are joined to it (a run started by the debugger begins with a trace on packet); the halt line names the function and line the debugger is at; the trace in front of a run is decoded without storing its lines
* Support/orbtrace_gdb.py: the ITM filler written at every stop is 25 bytes on channels 27 to 31 (it was 15 on 29 to 31, which could leave the last bytes of a step in the trace port, so orbmortem was a step behind)
* Support/orbtrace_gdb.py: at every stop the trace port and a trace buffer in front of it (STM32H7) get a manual flush before the ITM filler; the ETM of a Cortex-M7 kept the last bytes of every step (the address it halted at) until the next one, so orbmortem was a step behind
* orbmortem: ended with a division by zero when a stop gave exactly one line (a single step with ETM4)
* orbprofile, ETM4: a trace restart ends the open calls and is counted; an indirect call lost in the gap was resolved to the restart address and never returned, so the timeline nested ever deeper and the call graph had calls that never happened
* orbprofile: -G keeps exception handlers in the timeline however short they are
* ETM4 on hardware: orbprofile and orbmortem were run on a Cortex-M7 (STM32H750 at 480 MHz, 80 MHz trace clock, about 40 MB/s of trace), which brought out the fixes below
* ETM4 decoder: an A-sync in a stream that is already synchronised no longer waits for the trace info packet, which lost the atoms sent in between; a buffer overrun in atom format 6; the zero count of the A-sync detection is cleared when decoding is restarted, and an A-sync of more than 11 zeros is accepted (it was missed when the bytes before it ended in a zero)
* orbprofile: fast path for ETM4, the runs of plain instructions between two branches are counted once and spread over the lines when a result is written (about 600 million instructions a second decoded on the recording)
* orbprofile: Ctrl+C ends the wait for the hub
* orbmortem: single steps in a debugger with ETM4 (-r): the buffer is kept across the stops and the lines of the last run are shown; an exception or debug halt is shown with the instructions that ran up to it
* orbmortem, ETM4: instructions were missing or shown as "ASSEMBLY NOT FOUND" where two decode windows meet; a window now runs on to the first address packet of the next one
* orbmortem, ETM4: every place where the trace restarts after the trace unit left something out (overflow, halt) is marked with a "TRACE RESTARTS HERE" line
* orbmortem: a decode window is limited by its number of lines as well as its length (-L, default 2 million lines); trace that decodes into about 1000 lines a byte made a 256 KB window hundreds of millions of lines, which took minutes and gigabytes
* orbmortem: a capture with no A-sync in it (a single step in a debugger) is decoded from its first I-sync, when it began after a pause in the trace or is read from a file; it showed nothing before
* Support/orbtrace_gdb.py: at every stop the end of the trace is pushed out of the target with ITM filler on channels 29 to 31, so short steps reach orbmortem (set orbtrace-flush off)
* Windows: a read that completed just as its timeout expired lost its data, so a client of the hub now and then missed a whole Orbflow frame (about 4 KB of trace, with nothing reported). All tools reading from the network or a file with a timeout were affected.
* orbprofile: trace faults (execution running off the end of one function into the next) are detected, counted on the live line and listed at the end
* orbprofile: -X <name> stops at the first lost data or trace fault and saves the received data (<name>.trace) and a per-second report (<name>.txt)
* orbprofile: after dropped data the decoder resyncs at the gap; it could carry on across the gap and count lines that never ran
* orbprofile (Windows): runs on performance cores and opts out of background throttling, so the decoder keeps up on hybrid processors
* Support/vscode: tasks, launch and settings files to run the trace tools beside a Cortex-Debug session, and the orb-line-counts extension that shows in the editor how many times each line ran
* Support/orbtrace_gdb.py: gdb commands trace-back, trace-calls and trace-auto, showing what ran before the program stopped
* orbmortem: -r resumes capturing by itself when trace returns after a stop, -H sets the hold time, -j writes the source lines of each capture to a file, O (or Shift-Right) opens the line under the cursor with the -C editor command (the key was never wired up)
* orbdata: -L live table of the latest values; orbdata_plot.py --live scrolling graph; --setup unlocks the DWT (Cortex-M7); --setup c takes variable addresses from the linker
* orbprofile: capture buffer memory is only used for trace waiting to be decoded; default limit raised to 1024 MiB
* orbprofile timeline: the function the trace started in (main) gets a bar; program name escaped (a Windows path made the file invalid JSON); the clock (instructions or cycles) is chosen once
* Support/timeline_calib.py: real time for an orbprofile timeline, from a function that runs at a known rate
* orbprofile: decoding about twice as fast (ETM3.5 decoder fast paths for P-headers and branch addresses, no debug text built unless asked for, instruction records linked to their successors, tight loop for plain instructions). Output unchanged.
* New tool orbdata: logs the values written to (or read from) up to four variables from DWT data trace, to CSV; --setup prints the comparator setup for gdb, Keil, IAR or C. gdb command dwtWatch, Support/orbdata_plot.py
* orbprofile: function timeline (-g <file>, -G <min length>): every call and exception as Chrome trace JSON, for ui.perfetto.dev or chrome://tracing
* orbprofile: live mode (-l <ms>): runs until CTRL-C, rewrites the coverage file and reports lines/functions/branches covered at every interval; -I 0 captures until CTRL-C
* orbprofile: when running until stopped, a full capture buffer discards data and resyncs instead of ending the capture; file input waits for the decoder
* orbprofile/orbtop (symbols): keep the line number of code objdump shows without source text (loops, code after a nested block, source file not found). Coverage missed those instructions and their branches.
* Update the bundled libdwarf from 0.7.0 to 2.3.3 (the three local patches are no longer needed)
* orbprofile: count conditional jumps (B<c>, CBZ, CBNZ) taken vs. fell through, written as KCacheGrind 'jcnd=' lines
* orbprofile: ETM4 (-P ETM4, Cortex-M7): an atom is a run of instructions up to a branch, with exceptions, indirect branches and return stack compression
* orbprofile: -c/--coverage-file writes an lcov tracefile with line, function and branch coverage (genhtml, VS Code Coverage Gutters)
* Add Support/orb2lcov.py to make the same lcov coverage from saved orbprofile KCacheGrind files, and to merge several runs
* Modify orblcd to receive shorter messages than word-length (if appropriate)
* Extend from-target timestamping to 1/10th microsecond resolution with rounding
* Add support for ITM rollover counters in orbtop (if they deliver information, they will be displayed)
* Add STM32 CORTEX-M33 support (Tested on STM32U5A5)
* Add communications pacing to orbtop for direct file reads
* Remove memory leak from orbtop
* Remove reference ro TPIU and ETM LAR's...they don't exist (per #156)
* Remove redundant access to DBGMCU on SAMD5 per #$157
* Fix legacy port reflection when monitoring is not switched on it orbuculum
* Fixup bug in _processFunctionDie & other loadelf fixes
* Improve demangling of C++ names

21st Sept 2024 (Version 2.2.0)

* Add COBS draining state to re-sync as quickly as possible
* Report when client is disconnected for not keeping up
* Addition of orbflow support (COBS over arbitary bearer with protocol on top)
* Support for ORBTrace 1.4 series gateware
* Support in-probe TPIU frame stripping
* Support TPIU frames in orbflow tag 1
* Individual clients no longer decode TPIU - use orbuculum mux if you need this
* Update saved file format to differentiate orbflow files from legacy
* Simplification of client handling (speedup and less crud)
* Various incremental improvements
* FreeBSD support
* orbtop: fix incremental memory use over time
* Python support moved to its own project
* Improved statistics reporting accurary
* Search for dynamic bmp endpoint
* Add pacing support for read from file
* Ensure utilities respect CTRL-C even when orbuculum mux is not available
* improved support for C++
* Addition of ETM4 decode (experimental)
* Timestamping for orbtop, in various formats
* Colour support in orbcat for metadata (timestamps)
* Exception reporting for orbtop
* OSX CI Builder support
* Orbuculum can now be used as a meson subproject
* sam5 session setup support
* NXP IMXRT117x session setup support
* s32K344 session setup support
* TM4C session setup support

30th June 2023 (Version 2.1.0)

* Support for host side and device side timestamping in orbtop
* Stability improvements
* Move to ninja/meson build system
* Cleaner stream abstraction for data sourcing
* Improved orbtop interval monotonicity
* Improved shutdown and error handling for orbuculum mux
* Suite and connected probe version reporting
* UART configuration in orbtrace for ORBTrace Mini
* Move to separate library to support third party tooling
* Better max interrupt depth tracking under overload conditions
* Automated udev and gdb init files installation in Linux builds
* Changes to usb transfer arrangments for improved performance
* Orbtop gains wall time and interrupt utilisation percentage
* Support for SWO over UART speed setting on ORBTRrace
* Improved OSX support
* Much improved windows support
* Python support
* Addition of orblcd utility for host-side emulation of lcd panels.

 (Version 2.0.0)
* Significant simplifications to the orbuculum mux to reduce load/improve throughput
* New longopts & some name changes to options
* makefile install and uninstall capability
* orbtrace utility now supports SWO
* Fix packet scheduling from orbuculum
* Move to semantic numbering - 2.00 becomes 2.0.0. 
* Various fixes in orbmortem for reliability and performance
* Improve timing of orbuculum mux to ensure data get flushed to orbmortem on crash
* Version bumped to 2.00 in Progress because of size and impact of changes
* Addition of `orbprofile` for ETM profiling and integration with {k/q}cachegrind, see https://github.com/KDE/kcachegrind.
* Addition of `orbmortem` for ETM/ETB post-mortem analysis.
* Licenses updated to use SPDX identifiers...the license itself hasn't changed, we just lost a chunk of text at the head of every file, with the license now in the LICENSE file.
* Orbtrace split off into separate repository
* Split of orbuculum into the network server (orbuculum) and the fifo server (orbfifo).
* Extensive changes to support orbtrace

3rd June 2022 (Version 1.13)

* Fix -v missing parameter
* Allow orbcat sockets to reconnect on loss of connection
* Add SAM5X SWO support
* Prevent segfault in orbtop when elf changes
* Fix assert when fpga has no data to deliver
* Add pyocd to list of trace sources
*Complete fix for specified length integers on 32 bit platforms (Rasbian support)
* Compatability with languages other than C family (specifically Rust)

23rd October 2020 (Version 1.10)

* Replace `master` with `main`.
* Single entry into a channel definition can be expanded multiple times (up to 4), so -c,z,"[%02x] %c" would print both a hex and ascii representation of a character, for example
* Link Monitoring and reporting (enabled with the `-m` option to orbuculum.
* Simple colour support (disable by commenting out `SCREEN_HANDLING` in the makefile).
* Internal restructuring to simplify the packet decode. This will help you if you want to implement your own handlers. See `orbcat.c` for a simple example, or `orbtop.c` if timestamp ordering is important to you.
* orbuculum now processes simple ISYNC messages, reporting them as type 8 in the hwevent fifo.
* ocbcat can now read directly from a file.
* orbcat and orbuculum can both terminate reading from a file when it's exhaused with the `-e` option.
* Addition of JSON output for orbtop
* Interrupt measurements have been added into orbtop
* Per interval status reporting (overflow, sync etc) has been
  added to the orbtop interactive display.
* povray splash screen generator
* Refactoring of fifo code to allow it to be optional in orbuculum.c

9th September 2019 (Version 1.00)

* Change to BSD from GPL License
* Fixes to command line options, raw output and HW event decoding
* Use of nextpnr-ice40 instead of arachne-pnr
* Extensive changes to gdbtrace.init

14th August 2019 (Version 0.23)

* Small edits to gdbtrace.init for tidying purposes
* Fix integration time units in orbtop
* Allow orbtop to gracefully restart when elf file is changed (e.g. on recompile)

13th August 2019 (Version 0.22 - no functional changes)

* Makefile/Include path change to allow compilation on OpenSuse

5th August 2019 (Version 0.22)

* Internal simplifications and tidying
* Fix signal bug which could lead to orbuculum bailing when a client disconnected

4th August 2019 (Version 0.21)

* gdbinit is changed to reference SWO rather than SWD (Issue #22)
* Support for higher speed connections using linux kernels that support the BOTHER option.
* Addition of C++ demangling support.
* Specific gdbinit support for STM32F4
* Small changes to support libftdi1.4 exclusively. It's essential you use this version of libftdi or higher!
