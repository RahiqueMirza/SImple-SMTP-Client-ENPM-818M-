//gcc SMTP_Client_ENPM818M.c -o SMTP_Client_ENPM818M -lssl -lcrypto

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define SERVER_PORT "587"
#define BUFFER_SIZE 1000
#define GMAIL_SERVER "smtp.gmail.com"

void send_command(int sockfd, const char *command) {
    printf("Sending command: %s", command);
    write(sockfd, command, strlen(command));
}

int read_response(int sockfd) {
    char buffer[BUFFER_SIZE];

    int n = read(sockfd, buffer, BUFFER_SIZE - 1);

    if (n <= 0) {
        fprintf(stderr, "Error reading server response\n");
        exit(1);
    }

    buffer[n] = '\0';
    printf("Server response: %s\n", buffer);
    int response_code = atoi(buffer);
    return response_code;

}

void send_command_tls(SSL *ssl, const char *command) {
    printf("Sending command: %s", command);
    int n = SSL_write(ssl, command, strlen(command));

    if (n <= 0) {
        fprintf(stderr, "Error sending TLS command\n");
        exit(1);
    }
}

int read_response_tls(SSL *ssl) {
    char buffer[BUFFER_SIZE];

    int n = SSL_read(ssl, buffer, BUFFER_SIZE - 1);

    if (n <= 0) {
        fprintf(stderr, "Error reading TLS response\n");
        exit(1);
    }

    buffer[n] = '\0';

    printf("Server response: %s\n", buffer);

    int response_code = atoi(buffer);

    return response_code;
}

int ehlo_handler(int sockfd, SSL *ssl, int useSSL){
    char hostname[BUFFER_SIZE];
    char ehlo_cmd[BUFFER_SIZE];

    if (gethostname(hostname, sizeof(hostname)) != 0) {
        return 0;
    }

    hostname[sizeof(hostname) - 1] = '\0';

    snprintf(ehlo_cmd, sizeof(ehlo_cmd), "EHLO %s\r\n", hostname);
    if(useSSL){
        send_command_tls(ssl, ehlo_cmd);
        if(read_response_tls(ssl) != 250){
            return 0;
        }   
    }
    else{
        send_command(sockfd, ehlo_cmd);
            if(read_response(sockfd) != 250){
        return 0;
        }
    }

    return 1;
}

SSL *starttls_handler(int sockfd) {

    // Create TLS context
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    // Require valid server certificates
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Create SSL object
    SSL *ssl = SSL_new(ctx);

    if (ssl == NULL) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Set hostname for SNI and certificate verification
    SSL_set_tlsext_host_name(ssl, GMAIL_SERVER);
    SSL_set1_host(ssl, GMAIL_SERVER);

    // Associate SSL object with existing TCP socket
    SSL_set_fd(ssl, sockfd);

    // Send STARTTLS over unencrypted TCP
    const char *command = "STARTTLS\r\n";

    write(sockfd, command, strlen(command));

    printf("Sending STARTTLS\n");

    // Read server's response (expect 220)
    if (read_response(sockfd) != 220) {
        fprintf(stderr, "Server rejected STARTTLS\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Perform TLS handshake
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "TLS handshake failed\n");
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }

    // Verify certificate validation
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        fprintf(stderr, "Server certificate verification failed\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return NULL;
    }

    printf("TLS connection established successfully!\n");

    return ssl;
}

int auth_handler(SSL *ssl, char *username, char *user_app_pass){
    char auth_string[BUFFER_SIZE];
    char encoded[BUFFER_SIZE];
    char auth_cmd[BUFFER_SIZE];
    int len = 1 + strlen(username) + 1 + strlen(user_app_pass);

    auth_string[0] = '\0';
    strcpy(auth_string + 1, username);
    auth_string[1 + strlen(username)] = '\0';
    strcpy(auth_string + 2 + strlen(username), user_app_pass);

    // Encode auth_string in Base64
    int encoded_len = EVP_EncodeBlock((unsigned char *)encoded, (unsigned char *)auth_string, len);
    encoded[encoded_len] = '\0';

    //Send Auth Command
    snprintf(auth_cmd, sizeof(auth_cmd), "AUTH PLAIN %s\r\n", encoded);
    printf("Sending command: AUTH PLAIN \r\n");
    int n = SSL_write(ssl, auth_cmd, strlen(auth_cmd));
    if (n <= 0) {
        fprintf(stderr, "Error sending TLS command\n");
        exit(1);
    }
    if(read_response_tls(ssl) != 235){
       return 0;
    }

    return 1;
}

int mail_from_handler(SSL *ssl, char *mailFrom){
    char mail_from_cmd[BUFFER_SIZE];

    snprintf(mail_from_cmd, sizeof(mail_from_cmd), "MAIL FROM: <%s>\r\n", mailFrom);
    send_command_tls(ssl, mail_from_cmd);
    if(read_response_tls(ssl) != 250){
        return 0;
    }   
    return 1;
}

int rcpt_to_handler(SSL *ssl, char *rcptTo){
    char rcpt_to_cmd[BUFFER_SIZE];

    snprintf(rcpt_to_cmd, sizeof(rcpt_to_cmd), "RCPT TO: <%s>\r\n", rcptTo);
    send_command_tls(ssl, rcpt_to_cmd);
    if(read_response_tls(ssl) != 250){
        return 0;
    }   
    return 1;
}

int data_handler(SSL *ssl, FILE *fp){
    char data_line[BUFFER_SIZE];

    send_command_tls(ssl, "DATA\r\n");
    if(read_response_tls(ssl) != 354){
        return 0;
    }

    if (fp == NULL) {
        return 0;
    }
    while (fgets(data_line, sizeof(data_line), fp) != NULL) {
        size_t len = strlen(data_line);

        // Remove existing newline
        while (len > 0 && (data_line[len - 1] == '\n' || data_line[len - 1] == '\r')){
            data_line[--len] = '\0';
        }

        // Append SMTP line ending
        data_line[len++] = '\r';
        data_line[len++] = '\n';
        data_line[len] = '\0';

        send_command_tls(ssl, data_line);
    }
    // send final "." to end data transmission
    send_command_tls(ssl, ".\r\n");
    if(read_response_tls(ssl) != 250){
        return 0;
    }  
    return 1;
}

int main(int argc, char *argv[]) {

    // Check that user has input their APP Password
    if (argc != 3) {
        fprintf(stderr, "Usage: %s ,<Username (email address)> <Gmail App Password>\n", argv[0]);
        exit(1);
    }
    char buffer[BUFFER_SIZE];
    char *mailFrom = "rahiquemirza@gmail.com";
    char *rcptTo = "rmirza13@umd.edu";
    char *body = "test";
    FILE *fp;


    char *username = argv[1];
    char *user_app_pass = argv[2];

    int sockfd = -1;
    struct addrinfo hints, *server_info, *p;

    // Configure DNS lookup
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    // Resolve Gmail SMTP server
    int status = getaddrinfo(GMAIL_SERVER, SERVER_PORT, &hints, &server_info);

    if (status != 0) {
        fprintf(stderr, "DNS lookup failed: %s\n", gai_strerror(status));
        exit(1);
    }

    printf("DNS lookup successful for %s\n", GMAIL_SERVER);

    // Try each returned IP address
    for (p = server_info; p != NULL; p = p->ai_next) {

        // Create socket
        sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol
        );

        if (sockfd < 0) {
            continue;
        }

        // Connect to SMTP server
        if (connect(sockfd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }

        close(sockfd);
        sockfd = -1;
    }

    freeaddrinfo(server_info);

    // Check connection
    if (sockfd < 0) {
        fprintf(stderr, "Could not connect to Gmail SMTP server\n");
        goto cleanup;
    }

    printf("Connected to Gmail SMTP server!\n");

    // Read initial SMTP greeting
    if (read_response(sockfd) != 220) {
        fprintf(stderr, "Invalid SMTP greeting\n");
        goto cleanup;
    }

    // Send EHLO
    if(ehlo_handler(sockfd, NULL, 0) == 0){
        fprintf(stderr, "EHLO failed\n");
        goto cleanup;
    }

    // Initialialize StartTLS
    SSL *ssl = starttls_handler(sockfd);
    if (ssl == NULL) {
        goto cleanup;
    }
    SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);

    // Send EHLO Again once TLS encryption enabled
    if(ehlo_handler(sockfd, ssl, 1) == 0){
        fprintf(stderr, "EHLO failed\n");
        goto cleanup;
    }

    //Authenticate with server
    if(auth_handler(ssl, username, user_app_pass) == 0){
        fprintf(stderr, "Authentification failed\n");
        goto cleanup;
    }

    // Send Sender and Recipient  
    if(mail_from_handler(ssl, mailFrom) == 0){
        fprintf(stderr, "MAIL FROM failed\n");
        goto cleanup;
    }

    if(rcpt_to_handler(ssl, rcptTo) == 0){
        fprintf(stderr, "RCPT TO failed\n");
        goto cleanup;
    }

    //open data file and send to server
    fp = fopen("email.txt", "r");
    if(data_handler(ssl, fp) == 0){
        fprintf(stderr, "DATA failed\n");
        goto cleanup;
    }


    // Send SMTP QUIT
    send_command_tls(ssl, "QUIT\r\n");
    int response = read_response_tls(ssl);
    if (response != 221) {
        fprintf(stderr, "Unexpected QUIT response: %d\n", response);
    }

cleanup:
    printf("Cleaning up resources...\n");

    // TLS cleanup
    if (ssl != NULL) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }

    if (ctx != NULL) {
        SSL_CTX_free(ctx);
    }

    // TCP cleanup
    if (sockfd >= 0) {
        close(sockfd);
    }

    // close FILE pointer
    if (fp != NULL) {
        fclose(fp);
    }
    
    printf("Cleanup complete.\n");

    return 0;
}
