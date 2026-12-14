/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2020 - 2026
*
*  TITLE:       PROVDB.CPP
*
*  VERSION:     1.48
*
*  DATE:        01 Apr 2026
*
*  Embedded providers database definitions.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#include "global.h"

//
// Empty, optional use. Should replicate Tanikaze db layout.
//
// N.B. EntryCount is intentionally zero: this build embeds no driver resources
// (see resource.rc), so an "empty" table must be rejected by the database
// validation instead of being accepted as a single all-zero entry that later
// fails with a bogus provider at index 0.
//
KDU_DB_ENTRY gEmbeddedProvEntry[] = { {} };

#define KDU_EMBEDDED_DB_ENTRIES 0

extern "C" {

    KDU_DB gProvTableEmbedded = {
        KDU_EMBEDDED_DB_ENTRIES,
        gEmbeddedProvEntry
    };

    KDU_DB_VERSION gVersionEmbedded = {
        KDU_VERSION_MAJOR,
        KDU_VERSION_MINOR,
        KDU_VERSION_REVISION,
        KDU_VERSION_BUILD
    };

}
