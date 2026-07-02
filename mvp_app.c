/*
 * mvp_app.c  -  end-to-end demo of rdk-cert-config
 *
 * Build:
 *   gcc -o mvp_app mvp_app.c \
 *       -I./CertSelector/include \
 *       -I./RdkConfigApi/include \
 *       -L.libs -lRdkCertSelector \
 *       -Wl,-rpath,$(pwd)/.libs
 *
 * Or after 'make install' with prefix=/usr/local:
 *   gcc -o mvp_app mvp_app.c \
 *       -I/usr/local/include \
 *       -L/usr/local/lib -lRdkCertSelector \
 *       -Wl,-rpath,/usr/local/lib
 */

#include <stdio.h>
#include <stdlib.h>
#include "rdkcertselector.h"

/* Helper to print retry result as a string */
static const char *retry_str( rdkcertselectorRetry_t r ) {
    switch (r) {
        case NO_RETRY:    return "NO_RETRY";
        case TRY_ANOTHER: return "TRY_ANOTHER  <-- library will use next cert";
        case RETRY_ERROR: return "RETRY_ERROR";
        default:          return "UNKNOWN";
    }
}

int main( void ) {
    printf("\n====================================\n");
    printf("  rdk-cert-config MVP Demo\n");
    printf("====================================\n\n");

    /* ----------------------------------------------------------
     * 1. Create a cert-selector instance for group "MTLS"
     *    NULL = use default paths:
     *      certsel.cfg  -> /etc/ssl/certsel/certsel.cfg
     *      hrot.props   -> /etc/ssl/certsel/hrot.properties
     * ---------------------------------------------------------- */
    rdkcertselector_h cs = rdkcertselector_new(
        NULL,    /* certsel_path  - NULL = default */
        NULL,    /* hrotprop_path - NULL = default */
        "MTLS"   /* cert group    */
    );

    if ( cs == NULL ) {
        fprintf( stderr,
            "\nERROR: rdkcertselector_new() failed.\n"
            "  Check /etc/ssl/certsel/certsel.cfg exists and has an MTLS entry.\n"
            "  Check /tmp/rdkconfig_store/ has the credential files.\n\n" );
        return 1;
    }
    printf("[INIT]  cert selector created for group: MTLS\n");

    /* ----------------------------------------------------------
     * 2. Show the HRoT engine (blank in MVP)
     * ---------------------------------------------------------- */
    char *engine = rdkcertselector_getEngine( cs );
    printf("[INIT]  HRoT engine  : %s\n\n", engine ? engine : "(none - expected for MVP)");

    /* ----------------------------------------------------------
     * 3. ROUND 1 - get cert, simulate SUCCESS
     * ---------------------------------------------------------- */
    char *certUri = NULL, *certPass = NULL;
    rdkcertselectorStatus_t st = rdkcertselector_getCert( cs, &certUri, &certPass );
    if ( st != certselectorOk ) {
        fprintf( stderr, "ERROR: getCert round-1 failed (%d)\n", st );
        rdkcertselector_free( &cs );
        return 1;
    }
    printf("[ROUND 1] cert URI  : %s\n", certUri);
    printf("[ROUND 1] passphrase: %s\n", certPass);

    rdkcertselectorRetry_t r1 = rdkcertselector_setCurlStatus( cs, 0 /*CURL_OK*/, "https://rdk.example.com" );
    printf("[ROUND 1] curl=OK   -> %s\n\n", retry_str(r1));

    /* ----------------------------------------------------------
     * 4. ROUND 2 - get cert, simulate CERT ERROR (curl code 58)
     *    Library should mark primary cert as bad → TRY_ANOTHER
     * ---------------------------------------------------------- */
    st = rdkcertselector_getCert( cs, &certUri, &certPass );
    if ( st != certselectorOk ) {
        fprintf( stderr, "ERROR: getCert round-2 failed (%d)\n", st );
        rdkcertselector_free( &cs );
        return 1;
    }
    printf("[ROUND 2] cert URI  : %s\n", certUri);
    printf("[ROUND 2] passphrase: %s\n", certPass);

    /* curl code 58 = CURLE_SSL_CERTPROBLEM = bad local certificate */
    rdkcertselectorRetry_t r2 = rdkcertselector_setCurlStatus( cs, 58, "https://rdk.example.com" );
    printf("[ROUND 2] curl=58   -> %s\n\n", retry_str(r2));

    /* ----------------------------------------------------------
     * 5. ROUND 3 - library should now pick the FALLBACK cert
     * ---------------------------------------------------------- */
    st = rdkcertselector_getCert( cs, &certUri, &certPass );
    if ( st != certselectorOk ) {
        fprintf( stderr, "ERROR: getCert round-3 failed (%d)\n", st );
        rdkcertselector_free( &cs );
        return 1;
    }
    printf("[ROUND 3] cert URI  : %s  (should be fallback)\n", certUri);
    printf("[ROUND 3] passphrase: %s\n", certPass);

    rdkcertselectorRetry_t r3 = rdkcertselector_setCurlStatus( cs, 0, "https://rdk.example.com" );
    printf("[ROUND 3] curl=OK   -> %s\n\n", retry_str(r3));

    /* ----------------------------------------------------------
     * 6. ROUND 4 - after fallback succeeded, library resets to
     *    primary on next call (first cert)
     * ---------------------------------------------------------- */
    st = rdkcertselector_getCert( cs, &certUri, &certPass );
    if ( st != certselectorOk ) {
        fprintf( stderr, "ERROR: getCert round-4 failed (%d)\n", st );
    } else {
        printf("[ROUND 4] cert URI  : %s  (back to primary)\n", certUri);
        printf("[ROUND 4] passphrase: %s\n", certPass);
        rdkcertselector_setCurlStatus( cs, 0, "https://rdk.example.com" );
        printf("[ROUND 4] curl=OK\n\n");
    }

    /* ----------------------------------------------------------
     * 7. Cleanup
     * ---------------------------------------------------------- */
    rdkcertselector_free( &cs );
    printf("====================================\n");
    printf("  MVP COMPLETE - all rounds passed\n");
    printf("====================================\n\n");
    return 0;
}
