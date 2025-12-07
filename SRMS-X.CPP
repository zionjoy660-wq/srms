/* student_system.cpp (C++ version of your C code)
   Student management + credential handling + password hiding + creative extras.
   - If credentials.txt missing, it's created with defaults.
   - Password masked with '*' while typing (cross-platform).
   - 3 login attempts allowed, and audit logged to audit.log
   - Students stored as roll|name|marks
   - Search by name (case-insensitive substring)
   - Admin can add users and change passwords
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <vector>
#include <string>

#ifdef _WIN32
  #include <conio.h>
#else
  #include <termios.h>
  #include <unistd.h>
#endif

#define CREDENTIAL_FILE "credentials.txt"
#define STUDENT_FILE "students.txt"
#define AUDIT_FILE "audit.log"

#define MAXLEN 128

/* Globals for current user */
char currentUser[64] = "";
char currentRole[32] = "";

/* --------- Utility functions --------- */

void trim_newline(char *s) {
    size_t n = strlen(s);
    if (n > 0 && s[n-1] == '\n') s[n-1] = '\0';
}

/* get current timestamp text */
void now_text(char *buf, size_t n) {
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    strftime(buf, n, "%Y-%m-%d %H:%M:%S", tm);
}

/* append audit log */
void audit_log(const char *user, const char *action, const char *result) {
    FILE *f = fopen(AUDIT_FILE, "a");
    if (!f) return;
    char ts[64]; now_text(ts, sizeof(ts));
    fprintf(f, "%s | %s | %s | %s\n", ts, user ? user : "-", action, result);
    fclose(f);
}

/* case-insensitive substring */
int contains_ci(const char *hay, const char *needle) {
    if (!*needle) return 1;
    size_t nlen = strlen(needle);
    for (; *hay; ++hay) {
        size_t i;
        for (i = 0; i < nlen; ++i) {
            if (!hay[i]) break;
            if (tolower((unsigned char)hay[i]) != tolower((unsigned char)needle[i])) break;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

/* ---------- Password input (masking) ---------- */
/* Fills buf with typed password (maxlen includes NUL), prints '*' for each char */
void getPasswordMasked(char *buf, size_t maxlen) {
    size_t idx = 0;
#ifdef _WIN32
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n' && idx + 1 < maxlen) {
        if (ch == 8 || ch == 127) { /* backspace */
            if (idx > 0) {
                idx--;
                printf("\b \b");
            }
        } else {
            buf[idx++] = (char)ch;
            putchar('*');
        }
    }
    buf[idx] = '\0';
    putchar('\n');
#else
    struct termios oldt, newt;
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
        /* fallback */
        if (fgets(buf, (int)maxlen, stdin) == NULL) buf[0] = '\0';
        trim_newline(buf);
        return;
    }
    newt = oldt;
    newt.c_lflag &= ~(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF && idx + 1 < maxlen) {
        if (ch == 8 || ch == 127) {
            if (idx > 0) {
                idx--;
                printf("\b \b");
            }
        } else {
            buf[idx++] = (char)ch;
            putchar('*');
        }
    }
    buf[idx] = '\0';
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    putchar('\n');
#endif
}

/* ---------- Credentials helper ---------- */

/* If credentials file missing, create default accounts */
void ensure_credentials_exist(void) {
    FILE *fp = fopen(CREDENTIAL_FILE, "r");
    if (fp) { fclose(fp); return; }
    fp = fopen(CREDENTIAL_FILE, "w");
    if (!fp) {
        printf("Error: cannot create %s\n", CREDENTIAL_FILE);
        return;
    }
    /* default users: admin, staff, guest
       Format: username password role
    */
    fprintf(fp, "admin 123 ADMIN\n");
    fprintf(fp, "staff1 111 STAFF\n");
    fprintf(fp, "guest 000 GUEST\n");
    fclose(fp);
    printf("[Info] %s was missing, default credentials created.\n", CREDENTIAL_FILE);
    printf("       Default: admin/123 (ADMIN), staff1/111 (STAFF), guest/000 (GUEST)\n");
}

/* check password strength (simple) */
int password_strength_ok(const char *pw) {
    int len = (int)strlen(pw);
    if (len < 5) return 0;
    int hasLower=0, hasUpper=0, hasDigit=0;
    for (int i=0;i<len;++i) {
        if (islower((unsigned char)pw[i])) hasLower=1;
        else if (isupper((unsigned char)pw[i])) hasUpper=1;
        else if (isdigit((unsigned char)pw[i])) hasDigit=1;
    }
    return (hasLower + hasUpper + hasDigit) >= 2; /* at least two kinds */
}

/* add new credential (admin action) */
int add_credential_interactive(void) {
    char user[MAXLEN], pass[MAXLEN], role[MAXLEN];
    printf("New username: ");
    if (scanf("%127s", user) != 1) return 0;
    int c; while ((c = getchar()) != '\n' && c != EOF) {}
    printf("New password (will be hidden): ");
    getPasswordMasked(pass, sizeof(pass));
    if (!password_strength_ok(pass)) {
        printf("Password too weak: min 5 chars and at least 2 of (lower, upper, digit).\n");
        return 0;
    }
    printf("Role (ADMIN/STAFF/GUEST): ");
    if (scanf("%127s", role) != 1) return 0;
    while ((c = getchar()) != '\n' && c != EOF) {}

    /* append */
    FILE *fp = fopen(CREDENTIAL_FILE, "a");
    if (!fp) { printf("Cannot open credentials file for writing.\n"); return 0; }
    fprintf(fp, "%s %s %s\n", user, pass, role);
    fclose(fp);
    printf("User '%s' added with role %s\n", user, role);
    return 1;
}

/* change existing password for current user (interactive) */
int change_my_password(void) {
    char oldpw[MAXLEN], newpw[MAXLEN];
    printf("Enter current password: ");
    getPasswordMasked(oldpw, sizeof(oldpw));

    /* read file and find user */
    FILE *fp = fopen(CREDENTIAL_FILE, "r");
    if (!fp) { printf("cred file missing\n"); return 0; }

    int found = 0;
    std::vector<std::string> lines;
    char buf[MAXLEN];

    while (fgets(buf, MAXLEN, fp)) {
        trim_newline(buf);
        lines.push_back(std::string(buf));

        char u[MAXLEN], p[MAXLEN], r[MAXLEN];
        if (sscanf(buf, "%127s %127s %127s", u, p, r) == 3) {
            if (strcmp(u, currentUser) == 0 && strcmp(p, oldpw) == 0) {
                found = 1;
            }
        }
    }
    fclose(fp);

    if (!found) { 
        printf("Current password incorrect.\n"); 
        return 0; 
    }

    printf("Enter new password: ");
    getPasswordMasked(newpw, sizeof(newpw));
    if (!password_strength_ok(newpw)) {
        printf("Password too weak.\n"); 
        return 0;
    }

    /* rewrite file replacing password for user */
    fp = fopen(CREDENTIAL_FILE, "w");
    if (!fp) { 
        printf("Cannot open credentials for update.\n"); 
        return 0; 
    }

    for (size_t i = 0; i < lines.size(); ++i) {
        char u[MAXLEN], p[MAXLEN], r[MAXLEN];
        if (sscanf(lines[i].c_str(), "%127s %127s %127s", u, p, r) == 3) {
            if (strcmp(u, currentUser) == 0) {
                fprintf(fp, "%s %s %s\n", u, newpw, r);
            } else {
                fprintf(fp, "%s %s %s\n", u, p, r);
            }
        } else {
            fprintf(fp, "%s\n", lines[i].c_str());
        }
    }
    fclose(fp);
    printf("Password changed for %s\n", currentUser);
    return 1;
}

/* ---------- Login (3 attempts, password masked) ---------- */
int login_system(void) {
    ensure_credentials_exist();
    int attempts = 0;
    char inUser[MAXLEN], inPass[MAXLEN];
    while (attempts < 3) {
        printf("====== Login ======\n");
        printf("Username: ");
        if (scanf("%127s", inUser) != 1) return 0;
        int c; while ((c = getchar()) != '\n' && c != EOF) {}
        printf("Password: ");
        getPasswordMasked(inPass, sizeof(inPass));

        /* open cred file and check */
        FILE *fp = fopen(CREDENTIAL_FILE, "r");
        if (!fp) {
            printf("Credential file missing or cannot open.\n");
            audit_log(inUser, "login", "file_missing");
            return 0;
        }
        int ok = 0;
        char u[MAXLEN], p[MAXLEN], r[MAXLEN];
        while (fscanf(fp, "%127s %127s %127s", u, p, r) == 3) {
            if (strcmp(inUser, u) == 0 && strcmp(inPass, p) == 0) {
                ok = 1;
                strncpy(currentUser, u, sizeof(currentUser)-1);
                strncpy(currentRole, r, sizeof(currentRole)-1);
                currentUser[sizeof(currentUser)-1] = '\0';
                currentRole[sizeof(currentRole)-1] = '\0';
                break;
            }
        }
        fclose(fp);
        if (ok) {
            audit_log(currentUser, "login", "success");
            printf("Login successful. Welcome %s (%s)\n", currentUser, currentRole);
            return 1;
        } else {
            attempts++;
            char msg[64];
            snprintf(msg, sizeof(msg), "failed_attempt_%d", attempts);
            audit_log(inUser, "login", msg);
            if (attempts < 3) printf("Invalid credentials. Attempts left: %d\n", 3 - attempts);
            else printf("Invalid credentials. No attempts left.\n");
        }
    }
    return 0;
}

/* ---------- Student operations (roll|name|marks) ---------- */

void add_student(void) {
    int roll;
    char name[256];
    char marks_str[64];
    float marks;
    printf("Enter Roll: ");
    if (scanf("%d", &roll) != 1) { 
        printf("Invalid roll.\n"); 
        int c; while ((c = getchar()) != '\n' && c != EOF) {} 
        return; 
    }
    int c; while ((c = getchar()) != '\n' && c != EOF) {}
    printf("Enter Name: ");
    if (!fgets(name, sizeof(name), stdin)) { name[0] = '\0'; }
    trim_newline(name);
    printf("Enter Marks: ");
    if (!fgets(marks_str, sizeof(marks_str), stdin)) { marks = 0.0f; }
    else marks = (float)atof(marks_str);
    FILE *fp = fopen(STUDENT_FILE, "a");
    if (!fp) { printf("Cannot open student file.\n"); return; }
    fprintf(fp, "%d|%s|%.2f\n", roll, name, marks);
    fclose(fp);
    printf("Student added: %d | %s | %.2f\n", roll, name, marks);
}

void display_students(void) {
    FILE *fp = fopen(STUDENT_FILE, "r");
    if (!fp) { printf("No students found.\n"); return; }
    char line[512];
    printf("Roll\tName\t\tMarks\n");
    printf("----\t----\t\t-----\n");
    while (fgets(line, sizeof(line), fp)) {
        int roll; char name[256]; float marks;
        if (sscanf(line, "%d|%255[^|]|%f", &roll, name, &marks) == 3) {
            printf("%d\t%s\t\t%.2f\n", roll, name, marks);
        }
    }
    fclose(fp);
}

void search_by_name(void) {
    char q[MAXLEN];
    int c; while ((c = getchar()) != '\n' && c != EOF) {}
    printf("Enter name or part of name to search: ");
    if (!fgets(q, sizeof(q), stdin)) { q[0]='\0'; }
    trim_newline(q);
    if (q[0] == '\0') { printf("Empty query.\n"); return; }
    FILE *fp = fopen(STUDENT_FILE, "r");
    if (!fp) { printf("No students found.\n"); return; }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        int roll; char name[256]; float marks;
        if (sscanf(line, "%d|%255[^|]|%f", &roll, name, &marks) == 3) {
            if (contains_ci(name, q)) {
                printf("%d | %s | %.2f\n", roll, name, marks);
                found = 1;
            }
        }
    }
    if (!found) printf("No matches for '%s'\n", q);
    fclose(fp);
}

void update_student(void) {
    int target;
    printf("Enter roll to update: ");
    if (scanf("%d", &target) != 1) { 
        printf("Invalid roll.\n"); 
        int c; while ((c = getchar()) != '\n' && c != EOF) {} 
        return; 
    }
    int c; while ((c = getchar()) != '\n' && c != EOF) {}
    FILE *fp = fopen(STUDENT_FILE, "r");
    if (!fp) { printf("No students found.\n"); return; }
    FILE *tmp = fopen("temp_students.txt", "w");
    if (!tmp) { fclose(fp); printf("Cannot create temp file.\n"); return; }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        int roll; char name[256]; float marks;
        if (sscanf(line, "%d|%255[^|]|%f", &roll, name, &marks) == 3) {
            if (roll == target) {
                found = 1;
                char newname[256], smarks[64];
                printf("Current: %d | %s | %.2f\n", roll, name, marks);
                printf("New Name (leave blank to keep): ");
                if (!fgets(newname, sizeof(newname), stdin)) newname[0]='\0';
                trim_newline(newname);
                if (newname[0] == '\0') strcpy(newname, name);
                printf("New Marks (leave blank to keep): ");
                if (!fgets(smarks, sizeof(smarks), stdin)) smarks[0]='\0';
                float newmarks = (smarks[0] == '\0') ? marks : (float)atof(smarks);
                fprintf(tmp, "%d|%s|%.2f\n", roll, newname, newmarks);
            } else {
                fprintf(tmp, "%d|%s|%.2f\n", roll, name, marks);
            }
        }
    }
    fclose(fp); fclose(tmp);
    remove(STUDENT_FILE); rename("temp_students.txt", STUDENT_FILE);
    if (found) printf("Student updated.\n"); else printf("Roll %d not found.\n", target);
}

void delete_student(void) {
    int target;
    printf("Enter roll to delete: ");
    if (scanf("%d", &target) != 1) { 
        printf("Invalid roll.\n"); 
        int c; while ((c = getchar()) != '\n' && c != EOF) {} 
        return; 
    }
    int c; while ((c = getchar()) != '\n' && c != EOF) {}
    FILE *fp = fopen(STUDENT_FILE, "r");
    if (!fp) { printf("No students found.\n"); return; }
    FILE *tmp = fopen("temp_students.txt", "w");
    if (!tmp) { fclose(fp); printf("Cannot create temp file.\n"); return; }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        int roll; char name[256]; float marks;
        if (sscanf(line, "%d|%255[^|]|%f", &roll, name, &marks) == 3) {
            if (roll == target) { found = 1; /* skip */ }
            else fprintf(tmp, "%d|%s|%.2f\n", roll, name, marks);
        }
    }
    fclose(fp); fclose(tmp);
    remove(STUDENT_FILE); rename("temp_students.txt", STUDENT_FILE);
    if (found) printf("Student with roll %d deleted.\n", target);
    else printf("Roll %d not found.\n", target);
}

/* ---------- Menus ---------- */

void admin_menu(void) {
    while (1) {
        printf("\n==== ADMIN MENU ====\n");
        printf("1. Add Student\n2. Display Students\n3. Search by Name\n4. Update Student\n5. Delete Student\n6. Add User\n7. Change My Password\n8. Logout\n");
        printf("Choice: ");
        int choice;
        if (scanf("%d", &choice) != 1) { 
            int c; while ((c = getchar()) != '\n' && c != EOF) {} 
            printf("Invalid.\n"); 
            continue; 
        }
        int c; while ((c = getchar()) != '\n' && c != EOF) {}
        switch (choice) {
            case 1: add_student(); break;
            case 2: display_students(); break;
            case 3: search_by_name(); break;
            case 4: update_student(); break;
            case 5: delete_student(); break;
            case 6: add_credential_interactive(); break;
            case 7: change_my_password(); break;
            case 8: printf("Logging out...\n"); return;
            default: printf("Invalid choice\n");
        }
    }
}

void staff_menu(void) {
    while (1) {
        printf("\n==== STAFF MENU ====\n");
        printf("1. Add Student\n2. Display Students\n3. Search by Name\n4. Update Student\n5. Logout\n");
        printf("Choice: ");
        int choice;
        if (scanf("%d", &choice) != 1) { 
            int c; while ((c = getchar()) != '\n' && c != EOF) {} 
            printf("Invalid.\n"); 
            continue; 
        }
        int c; while ((c = getchar()) != '\n' && c != EOF) {}
        switch (choice) {
            case 1: add_student(); break;
            case 2: display_students(); break;
            case 3: search_by_name(); break;
            case 4: update_student(); break;
            case 5: printf("Logging out...\n"); return;
            default: printf("Invalid choice\n");
        }
    }
}

void guest_menu(void) {
    while (1) {
        printf("\n==== GUEST MENU ====\n");
        printf("1. Display Students\n2. Search by Name\n3. Logout\n");
        printf("Choice: ");
        int choice;
        if (scanf("%d", &choice) != 1) { 
            int c; while ((c = getchar()) != '\n' && c != EOF) {} 
            printf("Invalid.\n"); 
            continue; 
        }
        int c; while ((c = getchar()) != '\n' && c != EOF) {}
        switch (choice) {
            case 1: display_students(); break;
            case 2: search_by_name(); break;
            case 3: printf("Logging out...\n"); return;
            default: printf("Invalid choice\n");
        }
    }
}

/* ---------- main ---------- */

int main(void) {
    if (!login_system()) {
        printf("Login failed. Exiting...\n");
        return 0;
    }
    /* route by role (case-insensitive) */
    char roleUpper[MAXLEN]; 
    size_t i;
    for (i=0;i<strlen(currentRole) && i+1<sizeof(roleUpper);++i) 
        roleUpper[i] = (char)toupper((unsigned char)currentRole[i]);
    roleUpper[strlen(currentRole)] = '\0';

    if (strcmp(roleUpper, "ADMIN") == 0) admin_menu();
    else if (strcmp(roleUpper, "STAFF") == 0) staff_menu();
    else guest_menu();

    printf("Goodbye!\n");
    return 0;
}