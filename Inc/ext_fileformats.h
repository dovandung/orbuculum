/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * External file format writing module for Orbuculum
 * =================================================
 *
 */

#ifndef _EXT_FF_H_
#define _EXT_FF_H_

#include <stdint.h>
#include <inttypes.h>
#include <stdbool.h>

#include "uthash.h"
#include "symbols.h"

#ifdef __cplusplus
extern "C" {
#endif


/* Execution of an instruction. We maintain a lot of information, but it's a PC, so we've got the room :-) */
struct execEntryHash
{
    /* The address in the memory map of the target */
    uint32_t addr;
    uint32_t codes;

    /* Counter at assembly and source line levels */
    uint64_t count;                      /* Instruction level count */
    uint64_t scount;                     /* Source level count (applied to first instruction of a new source line) */
    uint64_t cycles;                     /* Cycles spent on this instruction (cycle accurate trace only) */
    uint64_t taken;                      /* Times a conditional jump was taken (rest of count fell through) */

    /* Details about this instruction */
    bool     isJump;                     /* Flag if this is a jump instruction */
    bool     isCondJump;                 /* Flag if this is a conditional jump (B<c>, CBZ, CBNZ) */
    /* Shortcuts for the decoder, filled in as the trace is followed */
    struct execEntryHash *seqH;          /* The instruction after this one */
    struct execEntryHash *jumpH;         /* Where this instruction last jumped to */
    struct subcall *callRec;             /* The call record this instruction last made... */
    uint32_t callDst;                    /* ...and where that call went */

    /* ETM4 fast path: the run of plain instructions after this one, up to the next one that gets an atom. */
    /* It always executes as a whole, so it is counted here once and shared out later (orbprofile.c).      */
    uint8_t  runState;                   /* 0 not looked at yet, 1 there is a run, 2 there is none to use */
    uint32_t runN;                       /* Instructions in the run (this one not included) */
    uint32_t runVisits;                  /* Source line changes inside the run */
    struct execEntryHash *runLast;       /* The last instruction of the run */
    uint64_t runPending;                 /* Times the run executed that are not in its instructions' counts yet */
    struct execEntryHash *runP0;         /* The instruction after the run, which gets the atom, if it is in the same function */
    bool     runP0Visit;                 /* ...and if it starts a new source line */

    bool     special;                    /* A jump, call or return: anything that needs more than counting */
    bool     isP0;                       /* ETM4: gets an atom (a branch, ISB, WFI or WFE) */
    bool     p0Sequential;               /* ETM4: ...that carries on with the next instruction (ISB, WFI, WFE) */
    bool     is4Byte;                    /* Flag for 4 byte instruction */
    bool     isSubCall;                  /* Flag for subroutine call (BL/BLX) */
    bool     isReturn;                   /* Flag for return */
    uint32_t jumpdest;                   /* Destination for a jump, if it's taken */

    /* Location of this line in source code */
    uint32_t fileindex;                  /* File index (from symbols.c) */
    uint32_t functionindex;              /* Function index (from symbols.c) */
    uint32_t line;                       /* Line number in identified file */
    const char *assyText;                /* Assembly line text */

    /* Hash handle to make construct hashable */
    UT_hash_handle hh;
};


/* Signature for a source/dest calling pair */
struct subcallSig
{
    uint32_t src;                       /* Where the call is from */
    uint32_t dst;                       /* Where the call is to */
};

struct subcallAccount
{
    struct subcallSig sig;
    uint64_t inTicks;
    bool tailChained;
};

/* Processed subcalls from routine to routine */
struct subcall
{
    struct subcallSig sig;              /* Calling and called side record, forming an index entry */

    struct execEntryHash *srch;         /* Calling side */
    struct execEntryHash *dsth;         /* Called side */

    /* Housekeeping */
    uint64_t myCost;                   /* Inclusive cost of this call */
    uint64_t myVisits;                 /* Inclusive source line visits of this call */
    uint64_t myCycles;                 /* Inclusive cycles of this call (cycle accurate trace only) */
    uint64_t count;                    /* Number of executions of this call */
    uint64_t inTicks;

    /* Hash handle to make construct hashable */
    UT_hash_handle hh;
};


// ====================================================================================================
bool ext_ff_outputDot( char *dotfile, struct subcall *subcallList, struct SymbolSet *ss );
bool ext_ff_outputProfile( char *profile, char *elffile, char *deleteMaterial, bool includeVisits, uint64_t timelen,
                           struct execEntryHash *insthead, struct subcall *subcallList, struct SymbolSet *ss );
/* Coverage totals, filled in by ext_ff_outputLcov */
struct coverageTotals
{
    uint32_t lines, linesHit;
    uint32_t functions, functionsHit;
    uint32_t branches, branchesHit;
};

bool ext_ff_outputLcov( char *lcovfile, char *deleteMaterial, struct execEntryHash *insthead, struct SymbolSet *ss, struct coverageTotals *totals );
// ====================================================================================================

#ifdef __cplusplus
}
#endif
#endif
