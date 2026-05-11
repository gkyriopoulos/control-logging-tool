#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/md5.h>
#include "rsa_assign_1_funcs.h"

#define MAX_LOGS 100
#define MAX_MALICIOUS 20
#define MAX_ACCESS 20
#define STRING_LENGTH 50
#define MAX_FILES 7

struct entry {
	int uid; /* user id (positive integer) */
	int access_type; /* access type values [0-2] */
	int action_denied; /* is action denied values [0-1] */

	time_t date; /* file access date */
	time_t time; /* file access time */

	char *file; /* filename (string) */
	char *path;	/*path*/
	char *fingerprint; /* file fingerprint */
};

struct potential_malicious{
	char files[MAX_FILES][STRING_LENGTH];
	int uid;
	int file_count;
	int intialized;
};

struct access{
	int uid;
	int changes;
	int intialized;
	char fingerprint[MD5_DIGEST_LENGTH];
};

void
usage(void)
{
	printf(
	       "\n"
	       "usage:\n"
	       "\t./monitor \n"
		   "Options:\n"
		   "-m, Prints malicious users\n"
		   "-i <filename>, Prints table of users that modified "
		   "the file <filename> and the number of modifications\n"
		   "-h, Help message\n\n"
		   );

	exit(1);
}


void 
list_unauthorized_accesses(FILE *log)
{	
	char* line;
	char* string1;
	char* string2;

	size_t len;

	int mod;
	int year;
    int month;
   	int day;
   	int hour;
    int min;
   	int sec;
   	int i = 0;
   	int j = 0;
   	int actual_logs;

   	int k = 0;
   	int foundFile;
   	int maliciousFound = 0;
   	struct potential_malicious p_malicious[MAX_MALICIOUS];

    struct tm tm_struct;
	struct entry all_logs[MAX_LOGS];

	/*This code snippet reads the decrypted log file put all the logs in a entry struct.*/

	for(j = 0; j < MAX_LOGS; j++){
  		all_logs[j].path =(char*)malloc(sizeof(char)*STRING_LENGTH);
  		all_logs[j].file = (char*)malloc(sizeof(char)*STRING_LENGTH);
  		all_logs[j].fingerprint = (char*)malloc(sizeof(char)*STRING_LENGTH);
	}

    while (getline(&line, &len, log) != -1){
        string1 = strtok(line, "=");
       	if ( (string2 = strtok(NULL, "=")) != NULL ){
       		/*Removing the /n*/
       		string2[strcspn(string2, "\n")] = 0;
       	};
       	/*Calculating i mod 9 (because we have 8 elements in the struct )*/
       	actual_logs = i/8;
       	mod= i%8;
		if ( mod == 0 ){
       		all_logs[actual_logs].uid = atoi(string2); 
       	}else if ( mod == 1){
       		strcpy(all_logs[actual_logs].path, string2);
       	}else if ( mod == 2){
       		strcpy(all_logs[actual_logs].file, string2);
       	}else if ( mod == 3){
       		sscanf(string2, "%d/%d/%d", &day, &month, &year);
       		tm_struct.tm_year = year - 1900;
    		tm_struct.tm_mon = month - 1;
    		tm_struct.tm_mday = day;
    		tm_struct.tm_hour = -1;
    		tm_struct.tm_min = -1;
    		tm_struct.tm_sec = -1;
   			tm_struct.tm_isdst = -1;
       		all_logs[actual_logs].date = mktime(&tm_struct);
       	}else if ( mod == 4){
       		sscanf(string2, "%d/%d/%d", &hour, &min, &sec);
       		tm_struct.tm_year = -1;
    		tm_struct.tm_mon = -1;
    		tm_struct.tm_mday = -1;
    		tm_struct.tm_hour = hour;
    		tm_struct.tm_min = min;
    		tm_struct.tm_sec = sec;
   			tm_struct.tm_isdst = -1;
       		all_logs[actual_logs].time = mktime(&tm_struct);
       	}else if ( mod == 5){
       		all_logs[actual_logs].access_type = atoi(string2);
       	}else if ( mod == 6){
       		all_logs[actual_logs].action_denied = atoi(string2);
       	}else if ( mod == 7){
       		strcpy(all_logs[actual_logs].fingerprint, string2);
       	}

  		i++;
    }

    actual_logs = i/8;

    /*****************************************************************/

    for( i = 0; i < MAX_MALICIOUS; i++){
		p_malicious[i].intialized = 0;
		memset(p_malicious[i].files, 0, sizeof(p_malicious[i].files));
	}

   	for( i=0; i < actual_logs; i++) {
   		if(all_logs[i].action_denied == 1){
   			for( j = 0; j < MAX_MALICIOUS; j++){
   				if( p_malicious[j].uid == all_logs[i].uid ){
   					foundFile = 0;
   					for( k = 0; k < p_malicious[j].file_count; k++){
   						if(!strcmp(p_malicious[j].files[k], all_logs[i].file)){
   							foundFile = 1;
   							break;
   						}
   					}
   					if(foundFile == 0){
   						if(p_malicious[j].file_count < MAX_FILES){
   							strcpy(p_malicious[j].files[p_malicious[j].file_count], all_logs[i].file);
   							p_malicious[j].file_count++;
   						}
   					}
   					break;	
   				}else{
   					if( p_malicious[j].intialized == 0 ){
	   					p_malicious[j].uid = all_logs[i].uid;
	   					strcpy(p_malicious[j].files[0], all_logs[i].file);
	   					p_malicious[j].file_count = 1;
	   					p_malicious[j].intialized = 1;
	   					break;
   					}
   				}		
   			}
      	}
   	}

	for(i = 0; i<MAX_MALICIOUS ;i++){
		if( (p_malicious[i].intialized == 1) && (p_malicious[i].file_count == MAX_FILES)){
			printf("User: %d is a malicious user.\n", p_malicious[i].uid);
			maliciousFound = 1;
   		}
	}
	
	if(maliciousFound == 0){
		printf("No malicious users detected :)\n");
	}

}


void
list_file_modifications(FILE *log, char *file_to_scan)
{
	char* line;
	char* string1;
	char* string2;

	size_t len;
	
	int mod;
	int year;
    int month;
   	int day;
   	int hour;
    int min;
   	int sec;
   	int i = 0;
   	int j = 0;
   	int actual_logs;

   	char fingerprint[MD5_DIGEST_LENGTH];

   	struct tm tm_struct;
	struct entry all_logs[MAX_LOGS];

	struct access all_access[MAX_ACCESS];

	for(j = 0; j < MAX_LOGS; j++){
  		all_logs[j].path =(char*)malloc(sizeof(char)*STRING_LENGTH);
  		all_logs[j].file = (char*)malloc(sizeof(char)*STRING_LENGTH);
  		all_logs[j].fingerprint = (char*)malloc(sizeof(char)*STRING_LENGTH);
	}

    while (getline(&line, &len, log) != -1){
        string1 = strtok(line, "=");
       	if ( (string2 = strtok(NULL, "=")) != NULL ){
       		/*Removing the /n*/
       		string2[strcspn(string2, "\n")] = 0;
       	};
       	/*Calculating i mod 9 (because we have 8 elements in the struct )*/
       	actual_logs = i/8;
       	mod= i%8;
		if ( mod == 0 ){
       		all_logs[actual_logs].uid = atoi(string2); 
       	}else if ( mod == 1){
       		strcpy(all_logs[actual_logs].path, string2);
       	}else if ( mod == 2){
       		strcpy(all_logs[actual_logs].file, string2);
       	}else if ( mod == 3){
       		sscanf(string2, "%d/%d/%d", &day, &month, &year);
       		tm_struct.tm_year = year - 1900;
    		tm_struct.tm_mon = month - 1;
    		tm_struct.tm_mday = day;
    		tm_struct.tm_hour = -1;
    		tm_struct.tm_min = -1;
    		tm_struct.tm_sec = -1;
   			tm_struct.tm_isdst = -1;
       		all_logs[actual_logs].date = mktime(&tm_struct);
       	}else if ( mod == 4){
       		sscanf(string2, "%d/%d/%d", &hour, &min, &sec);
       		tm_struct.tm_year = -1;
    		tm_struct.tm_mon = -1;
    		tm_struct.tm_mday = -1;
    		tm_struct.tm_hour = hour;
    		tm_struct.tm_min = min;
    		tm_struct.tm_sec = sec;
   			tm_struct.tm_isdst = -1;
       		all_logs[actual_logs].time = mktime(&tm_struct);
       	}else if ( mod == 5){
       		all_logs[actual_logs].access_type = atoi(string2);
       	}else if ( mod == 6){
       		all_logs[actual_logs].action_denied = atoi(string2);
       	}else if ( mod == 7){
       		strcpy(all_logs[actual_logs].fingerprint, string2);
       	}

  		i++;
    }

    actual_logs = i/8;

    for( i = 0; i < MAX_ACCESS; i++){
		all_access[i].intialized = 0;
		memset(all_access[i].fingerprint, 0, sizeof(all_access[i].fingerprint));
	}

   	for( i = 0; i < actual_logs; i++) {
   		if( strcmp(all_logs[i].file, file_to_scan) == 0){
   			for( j = 0; j < MAX_ACCESS; j++){
	   			if( all_access[j].uid == all_logs[i].uid ){
	   				if(strcmp(all_access[j].fingerprint, all_logs[i].fingerprint) != 0){
	   					strcpy(all_access[j].fingerprint, all_logs[i].fingerprint);
	   					all_access[j].changes++;
	  				}
	   				break;	
	   			}else{
	   				if( all_access[j].intialized == 0 ){
		   				all_access[j].uid = all_logs[i].uid;
		   				all_access[j].changes = 0;
		   				strcpy(all_access[j].fingerprint, all_logs[i].fingerprint);
		   				all_access[j].intialized = 1;
		   				break;
	   				}
	   			}		
   			}
   		}
   	}

   	for( i = 0; i < MAX_ACCESS; i++){
   		if(all_access[i].intialized == 1){
   			printf("(%s)User %d changed file %d time(s).\n", file_to_scan, all_access[i].uid, all_access[i].changes);
   		}
   	}
}


int 
main(int argc, char *argv[])
{
	int ch;
	FILE *log;

	if (argc < 2)
		usage();

	decrypt("private.key", "en_file_logging.log", "de_file_logging.log");
	log = fopen("./de_file_logging.log", "r");

	if (log == NULL) {
		printf("Error opening log file \"%s\"\n", "./log");
		return 1;
	}

	while ((ch = getopt(argc, argv, "hi:m")) != -1) {
		switch (ch) {		
		case 'i':
			list_file_modifications(log, optarg);
			break;
		case 'm':
			list_unauthorized_accesses(log);
			break;
		default:
			usage();
		}

	}

	fclose(log);
	argc -= optind;
	argv += optind;	
	
	return 0;
}
