#include "shahash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define flush(stdin) while(getchar() != '\n') //puliamo lo stdin (tasto invio)

//programma amministrativo stand-alone che permette di registrare un nuovo utente nel file "passwd",
//salvando lo username, l'hash SHA-512 della password e il livello di permessi.


int user_exists(const char *username) {
	// Restituisce 1 se lo username esiste già in passwd, 0 altrimenti

    FILE *fp = fopen("passwd", "r");
    if (fp == NULL) {
        // Se il file non esiste ancora, l'utente non può esistere
        return 0;
    }

    char *line = NULL;
    size_t len = 0;
    ssize_t read;
    int found = 0;

    while ((read = getline(&line, &len, fp)) != -1) {
        char *saveptr = NULL;
        // Estrae il primo campo prima della virgola (username)
        char *token = strtok_r(line, ",", &saveptr);
        if (token != NULL && strcmp(token, username) == 0) {
            found = 1;
            break;
        }
    }

    free(line);
    fclose(fp);
    return found;
}


int main(){
	
	char *name, *pass; //nome utente, password in chiaro
	int perms; //permessi dell'utente 

	printf("name: ");
	fflush(stdout);
	scanf("%ms", &name);

	if (user_exists(name)) {
		printf("Error: user '%s' already exists.\n", name);
		free(name);
		return 1;
	}

	printf("password: ");
	fflush(stdout);
	scanf("%ms", &pass);

perms:

	printf("perms (0 rd, 1 wr, 2 rdwr): ");
	
	if(scanf("%d", &perms) != 1){ //verifico che l'input sia un intero
		flush(stdin);
		printf("invalid value; try again\n");
		goto perms;
	}

	if (perms < 0 || perms > 2){ //verifico validità dei permessi
		printf("not a valid permission; try again\n");
		goto perms;
	}

	char *cr = sha512_hash(pass); //calcolo l'hash della password (crittografia della password)

	FILE *f = fopen("passwd", "a");

	fprintf(f, "%s,%s,%d,\n", name, cr, perms); //formatto la riga come: nome,hash,permessi,
	fclose(f); 

	return 0;
}

