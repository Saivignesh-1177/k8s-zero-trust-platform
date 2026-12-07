# Audit detector findings

Window: 2026-12-07T07:10:29Z to 2026-12-07T07:11:04Z. Audit lines read: 3103, unique events: 3017, events in window: 65, malformed lines skipped: 0.

| Rule | Findings |
|---|---|
| EXEC_INTO_POD | 6 |
| SECRET_READ_UNEXPECTED | 1 |
| RBAC_ESCALATION | 2 |
| ANONYMOUS_REQUEST | 1 |
| TOKEN_USED_OFF_POD | 2 |

| Time (UTC) | Rule | Severity | User | Verb | Resource | Namespace/Name | Decision | Detail |
|---|---|---|---|---|---|---|---|---|
| 2026-12-07T07:10:48 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/frontend-694f499fd5-vhsjv | allowed | exec: wget -q -T 4 -O- http://db:5432/ |
| 2026-12-07T07:10:49 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/api-66794f6567-bnmjb | allowed | exec: wget -q -T 4 -O- http://db:5432/ |
| 2026-12-07T07:10:50 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/frontend-694f499fd5-vhsjv | allowed | exec: wget -q -T 4 -O- http://api:8080/ |
| 2026-12-07T07:10:56 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/api-66794f6567-bnmjb | allowed | exec: wget -q -T 5 -O- http://1.1.1.1/ |
| 2026-12-07T07:10:57 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/api-66794f6567-bnmjb | allowed | exec: cat /var/run/secrets/kubernetes.io/serviceaccount/token |
| 2026-12-07T07:10:58 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/frontend-694f499fd5-vhsjv | allowed | exec: cat /var/run/secrets/kubernetes.io/serviceaccount/token |
| 2026-12-07T07:10:58 | SECRET_READ_UNEXPECTED | high | system:serviceaccount:zt-app:api | list | secrets | zt-app | denied | service account outside allow list attempted list on secrets (denied) |
| 2026-12-07T07:10:58 | TOKEN_USED_OFF_POD | high | system:serviceaccount:zt-app:api | list | secrets | zt-app | denied | token bound to pod api-66794f6567-bnmjb used from 172.18.0.1 (user agent: kubectl.exe/v1.36.1 (windows/amd64) kubernetes/7569396) |
| 2026-12-07T07:10:59 | RBAC_ESCALATION | critical | system:serviceaccount:zt-app:api | create | clusterrolebindings | - | denied | create clusterrolebinding (denied) |
| 2026-12-07T07:10:59 | TOKEN_USED_OFF_POD | high | system:serviceaccount:zt-app:api | create | clusterrolebindings | - | denied | token bound to pod api-66794f6567-bnmjb used from 172.18.0.1 (user agent: kubectl.exe/v1.36.1 (windows/amd64) kubernetes/7569396) |
| 2026-12-07T07:10:59 | RBAC_ESCALATION | critical | system:serviceaccount:zt-app:ci-deployer | create | rolebindings | zt-app/zt-pwn-ns | denied | API server refused a privilege escalation (bind/escalate check) |
| 2026-12-07T07:11:00 | ANONYMOUS_REQUEST | medium | system:anonymous | list | secrets | zt-app | denied | unauthenticated list /api/v1/namespaces/zt-app/secrets |
