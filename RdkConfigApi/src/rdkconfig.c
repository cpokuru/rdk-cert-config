/*
 * Copyright 2024 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * MVP IMPLEMENTATION: File-based credential store.
 * Each credential is stored as a plain file under /tmp/rdkconfig_store/<refname>
 * FOR DEVELOPMENT / TESTING ONLY - not for production use.
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <errno.h>
#include "rdkconfig.h"

#define STORE_DIR    "/tmp/rdkconfig_store"
#define MAX_REFNAME  128
#define MAX_CREDPATH 256

/* ------------------------------------------------------------------ */
/* Internal helpers                                                     */
/* ------------------------------------------------------------------ */

/* memwipe - always wipe without compiler optimising away */
static void memwipe( volatile void *mem, size_t sz ) {
    memset( (void *)mem, 0, sz );
}

/* ensure the store directory exists */
static void ensure_store_dir( void ) {
    struct stat st;
    if ( stat( STORE_DIR, &st ) != 0 ) {
        if ( mkdir( STORE_DIR, 0700 ) != 0 ) {
            fprintf( stderr, "rdkconfig: cannot create store dir %s: %s\n",
                     STORE_DIR, strerror(errno) );
        }
    }
}

/*
 * build_cred_path - construct full path to credential file.
 * Returns 0 on success, -1 on failure.
 * Rejects refnames containing '/' or '\' to prevent directory traversal.
 */
static int build_cred_path( char *path, size_t pathsz, const char *refname ) {
    if ( !refname || !path ) return -1;
    if ( strchr( refname, '/' ) || strchr( refname, '\\' ) ) {
        fprintf( stderr, "rdkconfig: invalid refname [%s]\n", refname );
        return -1;
    }
    if ( strlen( refname ) >= MAX_REFNAME ) {
        fprintf( stderr, "rdkconfig: refname too long [%s]\n", refname );
        return -1;
    }
    int n = snprintf( path, pathsz, "%s/%s", STORE_DIR, refname );
    return ( n > 0 && (size_t)n < pathsz ) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/*
 * rdkconfig_get
 * Retrieve raw credential bytes by refname.
 * Allocates *sbuff; caller must call rdkconfig_free() when done.
 * *sbuffsz = number of bytes read (does NOT include a null terminator).
 */
int rdkconfig_get( uint8_t **sbuff, size_t *sbuffsz, const char *refname ) {
    if ( !sbuff || !sbuffsz || !refname ) return RDKCONFIG_FAIL;

    char path[MAX_CREDPATH];
    if ( build_cred_path( path, sizeof(path), refname ) != 0 )
        return RDKCONFIG_FAIL;

    FILE *fp = fopen( path, "rb" );
    if ( !fp ) {
        fprintf( stderr, "rdkconfig_get: credential not found [%s]\n", path );
        return RDKCONFIG_FAIL;
    }

    /* get file size */
    fseek( fp, 0, SEEK_END );
    long sz = ftell( fp );
    rewind( fp );

    if ( sz <= 0 ) {
        fclose( fp );
        fprintf( stderr, "rdkconfig_get: empty credential file [%s]\n", path );
        return RDKCONFIG_FAIL;
    }

    /* allocate buffer (+1 for safety null, not counted in sbuffsz) */
    uint8_t *buf = (uint8_t *)malloc( (size_t)sz + 1 );
    if ( !buf ) {
        fclose( fp );
        return RDKCONFIG_FAIL;
    }

    size_t rd = fread( buf, 1, (size_t)sz, fp );
    fclose( fp );
    buf[rd] = '\0';   /* safety null - not included in reported size */

    *sbuff   = buf;
    *sbuffsz = rd;    /* raw byte count, no null terminator */
    return RDKCONFIG_OK;
}

/*
 * rdkconfig_getStr
 * Retrieve credential as a null-terminated C string.
 * Allocates *strbuff; caller must call rdkconfig_freeStr() when done.
 * *strbuffsz = byte count INCLUDING the null terminator.
 *
 * NOTE: CertSelector checks  if ( pc[pcsz-2] == '\n' )  to strip a trailing
 * newline, so *strbuffsz must equal strlen(string)+1 minimum.
 */
int rdkconfig_getStr( char **strbuff, size_t *strbuffsz, const char *refname ) {
    if ( !strbuff || !strbuffsz || !refname ) return RDKCONFIG_FAIL;

    uint8_t *raw  = NULL;
    size_t   rawsz = 0;

    if ( rdkconfig_get( &raw, &rawsz, refname ) != RDKCONFIG_OK )
        return RDKCONFIG_FAIL;

    /*
     * raw already has a safety null at raw[rawsz].
     * Report size as rawsz+1 so the caller's newline-strip logic
     * ( pc[pcsz-2] ) is safe when pcsz == rawsz+1.
     */
    *strbuff   = (char *)raw;
    *strbuffsz = rawsz + 1;   /* includes null terminator */
    return RDKCONFIG_OK;
}

/*
 * rdkconfig_set
 * Store raw credential bytes under refname.
 * Writes sbuff[0..sbuffsz-1] to STORE_DIR/<refname>.
 */
int rdkconfig_set( const char *refname, uint8_t *sbuff, size_t sbuffsz ) {
    if ( !refname || !sbuff || sbuffsz == 0 ) return RDKCONFIG_FAIL;

    ensure_store_dir();

    char path[MAX_CREDPATH];
    if ( build_cred_path( path, sizeof(path), refname ) != 0 )
        return RDKCONFIG_FAIL;

    FILE *fp = fopen( path, "wb" );
    if ( !fp ) {
        fprintf( stderr, "rdkconfig_set: cannot open [%s]: %s\n",
                 path, strerror(errno) );
        return RDKCONFIG_FAIL;
    }

    size_t wr = fwrite( sbuff, 1, sbuffsz, fp );
    fclose( fp );

    if ( wr != sbuffsz ) {
        fprintf( stderr, "rdkconfig_set: write error (%zu/%zu)\n", wr, sbuffsz );
        return RDKCONFIG_FAIL;
    }
    return RDKCONFIG_OK;
}

/*
 * rdkconfig_free
 * Wipe and free a buffer obtained from rdkconfig_get().
 */
int rdkconfig_free( uint8_t **sbuff, size_t sbuffsz ) {
    if ( sbuff == NULL )  return RDKCONFIG_FAIL;
    if ( *sbuff == NULL ) return RDKCONFIG_OK;   /* already freed - not an error */
    memwipe( *sbuff, sbuffsz );
    free( *sbuff );
    *sbuff = NULL;
    return RDKCONFIG_OK;
}

/*
 * rdkconfig_freeStr
 * Wipe and free a string buffer obtained from rdkconfig_getStr().
 */
int rdkconfig_freeStr( char **strbuff, size_t strbuffsz ) {
    return rdkconfig_free( (uint8_t **)strbuff, strbuffsz );
}
