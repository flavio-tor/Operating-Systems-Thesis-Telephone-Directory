#include <openssl/sha.h> //libreria crittografica OpenSSL (libcrypto): SHA512
#include <stdio.h>
#include <stdlib.h>
#include "shahash.h"
#include <string.h> //libreria per manipolazione stringhe

char* sha512_hash(const char* str) {
    /*
     * funzione che calcola l'hash SHA-512 di una stringa (contenente la password) e lo converte in esadecimale.
     * str: stringa in chiaro di cui calcolare l'hash.
     * valore di ritorno: puntatore alla stringa esadecimale allocata dinamicamente (128 caratteri + '\0'), 
     * oppure NULL in caso di errore di allocazione.
    */
    
    unsigned char hash[SHA512_DIGEST_LENGTH]; //buffer per hash binario (SHA512_DIGEST_LENGTH=64)
    
    SHA512(str, strlen(str), hash); //calcolo dell'hash utilizzando l'algoritmo matematico SHA-512

    char* output = malloc((SHA512_DIGEST_LENGTH * 2) + 1); //alloco stringa per rappresentazione esadecimale
    if (output == NULL) {
        return NULL;
    }

    for (int i = 0; i < SHA512_DIGEST_LENGTH; i++) {
        sprintf(output + (i * 2), "%02x", hash[i]); //binario grezzo (64B) -> stringa esadecimale ASCII (128B + 1B)
    }
    output[SHA512_DIGEST_LENGTH * 2] = '\0';

    return output; 
}
