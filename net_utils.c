#include "net_utils.h"
#include <stdlib.h> //libreria standard: atoi, malloc, free
#include <stdio.h> //libreria standard I/O: printf, scanf
#include <arpa/inet.h> //libreria di rete POSIX: htons

short int strtoport(char *port){ 
    /* 
     * funzione che converte una stringa contenente un numero di porta in un intero in Network Byte Order.
     * port: stringa che rappresenta il numero di porta (es. "8080").
     * valore di ritorno: numero di porta convertito in NBO
    */

#ifdef DEBUG
    printf("started strtoport\n");
#endif

    short int host = atoi(port); // string -> short int HBO/LE (host byte order / little endian)
    short int net = htons(host); // short int HBO/LE -> short int NB0/BE (network byte order / big endian)

#ifdef DEBUG
    printf("converted port is %d\n", net);
#endif

    return net; //porta in NBO

}

unsigned long strtoaddr(char *addr){ 
    /*
     * funzione che converte una stringa contenente un indirizzo IPv4 in un intero binario in NBO.
     * addr: stringa che rappresenta l'indirizzo IPv4 (es. "127.0.0.1").
     * valore di ritorno: indirizzo IPv4 convertito in network byte order, oppure -1 se il formato non è valido.
    */

#ifdef DEBUG
    printf("started strtoaddr\n");
#endif

    unsigned int a1, a2, a3, a4; //variabili per memorizzare i 4 numeri dell'indirizzo 
    char extra; // rileva eventuali caratteri residui dopo il 4° ottetto (es. "127.0.0.1.5")

    int num = sscanf(addr, "%d.%d.%d.%d%c", &a1, &a2, &a3, &a4, &extra); //memorizza in a1, a2, a3, a4 i 4 numeri dell'indirizzo 
    if (num != 4) return -1; // formato non valido o caratteri extra 

    if (a1 > 255 || a2 > 255 || a3 > 255 || a4 > 255) return -1; // ogni ottetto deve stare su 1 byte (0-255)

    unsigned long ret = a1 + (a2 << 8) + (a3 << 16) + (a4 << 24); //costruisco l'indirizzo IP shiftando manualmente i bit 

#ifdef DEBUG
    printf("converted address is %lu\n", ret);
#endif

    return ret; //indirizzo in NBO

}
