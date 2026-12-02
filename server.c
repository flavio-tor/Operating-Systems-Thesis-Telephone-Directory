#define _GNU_SOURCE //macro di abilitazione che attiva le estensioni GNU/Linux nelle librerie standard
#include <stdio.h>
#include <semaphore.h> //libreria POSIX per i semafori (sem_t, sem_init(), sem_wait(), sem_post())
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h> 
#include <arpa/inet.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <pthread.h> //libreria POSIX Threads (pthread_create(), pthread_detach()
#include <signal.h> //libreria per la gestione dei segnali (signal(), sigaction(), SIGINT, SIGPIPE)
#include <sys/syscall.h> 
#include "lookup.h"
#include "net_utils.h"
#include <openssl/sha.h>
#include <sys/time.h> //libreria per la gestione del timeout

#define gettid() syscall(SYS_gettid) //macro per ottenere il thread id del thread corrente
#define ADDR "127.0.0.1" //indirizzo di loopback (localhost) per il server
#define USER_ERROR 30 //errore dell'utente 
#define BACKLOG_SIZE 5 //dimensione massima della coda delle connessioni pendenti passata a listen()
#define MAX_USERNAME 128
#define MAX_PASSWORD SHA512_DIGEST_LENGTH*2 
#define MAX_NAME 128 
#define MAX_PHONE_NUMBER 20
#define READ 1 //operazione di lettura di un contatto
#define WRITE 2 //operazione di scrittura di un contatto
#define QUIT 3 //operazione di uscita dal programma
#define EZERO 0 //codice di errore per socket chiuso (quando send() o recv() ritornano 0)

sem_t write_file; //semaforo POSIX globale (condiviso tra i thread del processo) per gestire la scrittura tra i thread sul file 'contacts'

__thread char *tokenize; //variabile thread-local (__thread => ogni thread ha la sua copia) del puntatore per usare strtok_r in modo sicuro tra i thread 


//impacchettamento dei dati da passare al thread:
typedef struct thread_arg{ 
	int sockfd; //file descriptor del socket 
	struct sockaddr client; //struttura socket client
	socklen_t addrlen; //lunghezza della struttura socket client
}Thrd_arg; 

//enumerazione per associare i valori ai livelli di permesso:
typedef enum perms{ 
	RD, //RD=0
	WR, //WR=1
	RDWR //RDWR=2
}Perms;


void err_man(char *s){
	/*
	 * funzione di gestione degli errori: stampa un messaggio di errore e termina il programma.
	 * s: stringa descrittiva dell'operazione che ha generato l'errore. valore di ritorno: none.
	*/
	fprintf(stderr, "%s error; errno is %s. Exiting\n", s, strerror(errno));
	exit(EXIT_FAILURE);
}

void thread_err(char *s, int sock){
	/*
	 * funzione che è utilizzata per individuare eventuali errori che si verificano nel codice.
	 * s: stringa da allegare all'output di errore. sock: socket del client connesso. valore di ritorno: none.
	*/

	close(sock); //chiudo subito il socket dedicato al client, per evitare che rimanga appeso.

	if (errno == EPIPE){ //quando il thread prova a fare send() verso un client che ha già chiuso la connessione, send() ritornano -1 e errno = EPIPE 
		printf("Thread %lu client disconnected (SIGPIPE); exiting\n", gettid());
		pthread_exit((void *) 0); //thread esce senza errori, ritorna 0
	}

	else if (errno == EZERO){ //quando client chiude correttamente il socket (close()), la recv() sul server restituisce 0 senza toccare errno -> errno resta a 0
		printf("Thread %lu client disconnected (send() or recv() returned zero); exiting\n", gettid());
		pthread_exit((void *) 0); 
	}

	else{ //errore reale.
		fprintf(stderr, "%s error on %lu; errno is %s (id %d). Exiting thread\n", s, gettid(), strerror(errno), errno);
		pthread_exit((void *) -1); //thread esce con errore, ritorna -1
	}

}

void *server_thread(void *arg){
	/*
	 * questa funzione si occupa di gestire le interazioni con il client.
	 * arg: puntatore a una struct contenente il socket e l'indirizzo del client. valore di ritorno: none
	*/

	printf("Thread alive\n");

	//estraggo i dati passati al thread:
	Thrd_arg *client_info = (Thrd_arg *) arg; //cast (inverso) da void a ptr alla struct Thrd_arg -> per accedere ai suoi campi

	int sockfd = client_info -> sockfd; //estraggo il socket 
	
	struct sockaddr client_addr; //struct locale per memorizzare l'indirizzo del client
	memcpy(&client_addr, &(client_info -> client), sizeof(client_info -> client)); //copio i byte dell'indirizzo del client dentro una struttura locale client_addr usando memcpy().

	socklen_t addrlen = client_info -> addrlen; //estraggo la lunghezza della struttura dell'indirizzo del client

	free(client_info); //solo dopo aver copiato i dati, libero la memoria allocata per la struct Thrd_arg


	//imposto un timeout per le operazioni di recv() sul socket del client -> per evitare che il thread rimanga bloccato indefinitamente qualora il client non invii i dati:
	struct timeval timeout;
	timeout.tv_sec = 180; // Timeout di 180 secondi di inattività
	timeout.tv_usec = 0; // 0 microsecondi
	if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) { //attivo il timeout in ricezione sul socket del client.
    	thread_err("setsockopt()", sockfd);
	}

	//recupero nome utente e password:
	char *mess; //messaggio da inviare al client
	char buffer[MAX_USERNAME + MAX_PASSWORD + 3]; //buffer per ricevere username e password dal client (max 128 + max 128 + 2 per i ":" + 1 per '\0')
	char *uname, *pass;

	Perms permissions;

	login:

	//le informazioni saranno trasmesse nel seguente formato  ->  nome_utente:password

	errno = 0; //azzero errno prima della recv per distinguere 0 byte da errori reali
	if (recv(sockfd, buffer, MAX_USERNAME + MAX_PASSWORD + 2, MSG_WAITALL) <= 0) thread_err("recv()", sockfd); //ricevo username e password dal client (leggendo dal socket 258 byte)

	buffer[MAX_USERNAME + MAX_PASSWORD + 2] = '\0';

#ifdef DEBUG
	printf("received: %s\n", buffer);
#endif

	uname = strtok_r(buffer, ":", &tokenize); //estraggo il nome utente dal buffer 

#ifdef DEBUG
	printf("tok1\n");
#endif

	pass = strtok_r(NULL, ":", &tokenize); //estraggo la password dal buffer (il token successivo a uname è la password)

#ifdef DEBUG
	printf("tokenization done\n");
#endif

	if(lookup_access(uname, pass)){ //chiamo lookup_access per verificare le credenziali.
		mess = "INVALID_ACCESS";
		if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //se credenziali errate, invio messaggio di errore al client e torno al login.

#ifdef DEBUG
		printf("access failed for user %s\n", uname);
#endif
		goto login;

	}

	//se arrivo qui il login ha avuto successo.

#ifdef DEBUG
	printf("access granted\nuname: %s\npasswd: %s\n", uname, pass);
#endif

	permissions = get_permissions(uname); //recupero i permessi dell'utente loggato
	
	mess = "ACCESS_GRANTED";
	if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //invio messaggio di conferma al client
	
	char *name_buff, *number_buff; //puntatori per memorizzare il nome e il numero del contatto da cercare/creare
	char receive_buff[MAX_NAME + MAX_PHONE_NUMBER + 2]; //buffer per ricevere nome e numero del contatto da creare dal client 
	int name_len, num_len; //lunghezze dei dati ricevuti dal client
	char op; //carattere per ricevere l'operazione scelta dal client
	int op_int; //intero per memorizzare l'operazione scelta dal client (1 = ricerca, 2 = inserimento, 3 = uscita)
	
	//ciclo delle operazioni del client:
	op_choose:

	errno = 0;
	if (recv(sockfd, &op, 1, 0) <= 0) thread_err("recv()", sockfd); //ricevi l'operazione
	/*
	 * 1) Trova il contatto
	 * 2) Crea il contatto
	 * 3) Esci 
	 */

	op_int = op - '0';

#ifdef DEBUG
	printf("operation chosen: %d (received %c)\n", op_int, op);
#endif

	printf("Thread %lu asked operation %d\n", gettid(), op_int);

	switch(op_int){
		
		case READ:

			if (permissions == WR){
				mess = "OP_NO_GRANT";
				if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //invio messaggio di errore al client e torno al menu delle operazioni.

				goto op_choose;
			}

			name_buff = (char *) malloc((MAX_NAME + 1) * sizeof(char));

			mess = "OP_GRANT";
			if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //invio messaggio di conferma al client.
		
			errno = 0;
			if ((name_len = recv(sockfd, name_buff, MAX_NAME, 0)) <= 0) thread_err("recv()", sockfd); //ricevo il nome del contatto da cercare dal client.

			name_buff[name_len - 1] = '\0';

			number_buff = lookup_name(name_buff); //cerco il numero del contatto in 'contacts' a partire dal nome.

			if (number_buff == NULL){
				mess = "NOT_FOUND";
				
				if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd);
				free(name_buff);
				free(number_buff);
				
				goto op_choose;
			}

			if (send(sockfd, number_buff, strlen(number_buff) + 1, 0) <= 0) thread_err("send()", sockfd); //invio il numero del contatto al client.

			free(name_buff);
			free(number_buff);

			break;

		case WRITE:
			
			if (permissions == RD){
				mess = "OP_NO_GRANT";

				if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd);

				goto op_choose;
			}

			mess = "OP_GRANT";

			if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //invio messaggio di conferma al client.

			//anche qui le informazioni saranno ricevute come -> nome_contatto:numero:

			errno = 0;
			if (recv(sockfd, receive_buff, sizeof(receive_buff), MSG_WAITALL) <= 0) thread_err("recv()", sockfd); //ricevo nome e numero del contatto da creare dal client.

			name_buff = strtok_r(receive_buff, ":", &tokenize); //estraggo il nome del contatto dal buffer
			number_buff = strtok_r(NULL, ":", &tokenize); //estraggo il numero del contatto dal buffer

			//Sezione critica: uso semaforo POSIX per gestire concorrenza tra i thread
			sem_wait(&write_file); //acquisisco il gettone

			char *existing = lookup_name(name_buff); //controllo se il contatto esiste già
            if (existing != NULL){ 
                free(existing); //se il contatto esiste, libero la memoria allocata da lookup_name
                
                mess = "C_EXISTS"; //il contatto è già esistente
				sem_post(&write_file); // Rilasciamo subito il semaforo prima della send()

                if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //
                
                goto op_choose;
            }
	
			if (add_contact(name_buff, number_buff)){
				sem_post(&write_file); 
				thread_err("add_contact()", sockfd);
			}

			sem_post(&write_file); //rilascio il gettone (prima della send() per evitare di bloccare altri thread in attesa del semaforo)
			
			mess = "DONE";
			if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd);
			break;

		case QUIT:

			mess = "OP_GRANT";

			if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //invio messaggio di conferma al client.
			close(sockfd);
			pthread_exit(0);
			break;

		default:

			mess = "INVALID_OP";

			if (send(sockfd, mess, strlen(mess) + 1, 0) <= 0) thread_err("send()", sockfd); //invio messaggio di errore al client e torno al menu delle operazioni.
			break;
			
	}

	goto op_choose; 

}

void setup_handler(){
	/*
	 * funzione che imposta il gestore del segnale SIGPIPE a SIG_IGN, così da evitare la chiusura del server se un client chiude il socket.
	 * parametri: none. valore di ritorno: none
	*/
	
	struct sigaction siga; //struttura per impostare il gestore dei segnali

	siga.sa_handler = SIG_IGN; //azione: ignora il segnale SIGPIPE, così da evitare la chiusura del server se un client chiude il socket.
	sigemptyset(&siga.sa_mask); //inizializzo vuota la maschera dei segnali 
	siga.sa_flags = 0; //imposto a 0 i flag opzionali

	sigaction(SIGPIPE, &siga, NULL); //applico l'azione al segnale SIGPIPE

	return;

}

int main(int argc, char **argv){
	/*
	 * funzione principale del server: inizializza il gestore dei segnali, il semaforo POSIX e il socket TCP in ascolto,
	 * accettando continuamente nuove connessioni e assegnando ciascun client a un thread dedicato.
	*/
	
	if (argc < 3){
		fprintf(stderr, "usage: program_name address port\n");
		exit(USER_ERROR);
	}

	setup_handler(); //setup handler SIGPIPE

	sem_init(&write_file, 0, 1); //setup del semaforo

#ifdef DEBUG
	printf("semaphore initiated\n");
#endif

	//setup del socket:
	int main_sock = socket(AF_INET, SOCK_STREAM, 0); //usiamo TCP per le interazioni client-server
	if (main_sock < 0) err_man("(main) socket()");

#ifdef DEBUG
	printf("socket created\n");
#endif

	struct sockaddr_in serv_addr;

	memset(&serv_addr, 0, sizeof(serv_addr));

#ifdef DEBUG
	printf("memory set to 0\n");
#endif

	//riempio la struttura serv_addr impostando la famiglia IPv4 e convertendo porta e IP usando strtoport e strtoaddr:
	serv_addr.sin_family = AF_INET;
	serv_addr.sin_port = strtoport(argv[2]);
	serv_addr.sin_addr.s_addr = strtoaddr(argv[1]);

	if (serv_addr.sin_port == -1 || serv_addr.sin_addr.s_addr == -1){
		fprintf(stderr, "invalid address or port; the syntax should be XXX.XXX.XXX.XXX ABCDE\n");
		exit(USER_ERROR);
	}

	printf("initiating listening on %s:%s\n", argv[1], argv[2]);

	//per forzare l'uso immediato della porta anche se è in TIME_WAIT:
	int opt = 1;
	if (setsockopt(main_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
    	err_man("(main) setsockopt(SO_REUSEADDR)");
	}

	if (bind(main_sock, (struct sockaddr *) &serv_addr, sizeof(serv_addr)) < 0) err_man("(main) bind()"); //lega il socket creato all'indirizzo IP e alla porta specificati da argv[1] e argv[2].

#ifdef DEBUG
	printf("bind successful\n");
#endif

	if (listen(main_sock, BACKLOG_SIZE) < 0) err_man("(main) listen"); //rende il socket passivo (da attivo), cioè in ascolto, per accettare connessioni in arrivo. 

#ifdef DEBUG
	printf("listen successful\n");
#endif

	Thrd_arg *thread_arg;
	pthread_t tid;

	//inizio del main loop
	while(1){

		thread_arg = (Thrd_arg *) malloc(sizeof(Thrd_arg)); //allocazione dinamica della struct per passare i dati al thread

		thread_arg->addrlen = sizeof(struct sockaddr_in);

#ifdef DEBUG
		printf("initiating accept\n");
#endif

		thread_arg -> sockfd = accept(main_sock, &(thread_arg -> client) , &(thread_arg -> addrlen));
		
		if (thread_arg -> sockfd < 0) err_man("(main) accept()");

		printf("accept found; starting thread\n");

		if (pthread_create(&tid, NULL, server_thread, (void *) thread_arg)) err_man("(main) pthread_create");
		
		printf("Thread created; going back to listen\n");

		pthread_detach(tid); //marcando il thread come detached non sarà necessario fare la join, e quindi attendere che finisca;
							 //il main torna all'accept pronto per il prossimo client 

	}

}
