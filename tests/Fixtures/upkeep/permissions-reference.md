<!-- An excerpt of concepts/permissions-reference.md in github.com/microsoftgraph/microsoft-graph-docs-contrib, fetched 2026-12-04 and quoted unchanged (Microsoft's documentation, under the licence of that repository): the permissions the sign-in manifests ask for, and Mail.Send, which has both forms. Used by tests/Upkeep.Tests.ps1. -->

# Microsoft Graph permissions reference

## All permissions

### AccessReview.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | d07a8cc0-3d51-4b77-b3b0-32704d1f69fa | ebfcd32b-babb-40f4-a14b-42706e83bd28 |
| DisplayText | Read all access reviews | Read all access reviews that user can access |
| Description | Allows the app to read access reviews, reviewers, decisions and settings in the organization, without a signed-in user. | Allows the app to read access reviews, reviewers, decisions and settings that the signed-in user has access to in the organization. |
| AdminConsentRequired | Yes | Yes |

---

### AdministrativeUnit.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 134fd756-38ce-4afd-ba33-e9623dbe66c2 | 3361d15d-be43-4de6-b441-3c746d05163d |
| DisplayText | Read all administrative units | Read administrative units |
| Description | Allows the app to read administrative units and administrative unit membership without a signed-in user. | Allows the app to read administrative units and administrative unit membership on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### AgentIdentity.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | b2b8f011-2898-4234-9092-5059f6c1ebfa | 5e850691-d86a-4b24-bfa6-8a52fb37a0c1 |
| DisplayText | Read all agent identities | Read all agent identities |
| Description | Allows the app to read all agent identities without a signed-in user. | Allows the client to read all agent identities on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### AgentIdentityBlueprint.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 7547a7d1-36fa-4479-9c31-559a600eaa4f | 26512dc8-1364-4e9f-867c-6d8b22a9e162 |
| DisplayText | Read all agent identity blueprints | Read all agent identity blueprints |
| Description | Allows the client to read all agent identity blueprints without a signed-in user. | Allows the client to read all agent identity blueprints on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### AgentIdentityBlueprintPrincipal.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 9361dea9-4524-493d-941d-f1b65aaf6c7c | 88c856a2-de61-4632-b2d4-ac503cbc8dd2 |
| DisplayText | Read agent identity blueprint principals. | Read agent identity blueprint principals. |
| Description | Allows reading agent identity blueprint principals without a signed-in user. | Allows reading agent identity blueprint principals on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### Application.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30 | c79f8feb-a9db-4090-85f9-90d820caa0eb |
| DisplayText | Read all applications | Read applications |
| Description | Allows the app to read all applications and service principals without a signed-in user. | Allows the app to read applications and service principals on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |


---

### AttackSimulation.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 93283d0a-6322-4fa8-966b-8c121624760d | 104a7a4b-ca76-4677-b7e7-2f4bc482f381 |
| DisplayText | Read attack simulation data of an organization | Read attack simulation data of an organization |
| Description | Allows the app to read attack simulation and training data for an organization without a signed-in user. | Allows the app to read attack simulation and training data for an organization for the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### AuditLog.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | b0afded3-3588-46d8-8b3d-9842eff778da | e4c9e354-4dc5-45b8-9e7c-e1393b0b1a20 |
| DisplayText | Read all audit log data | Read audit log data |
| Description | Allows the app to read and query your audit log activities, without a signed-in user. | Allows the app to read and query your audit log activities, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### BackupRestore-Configuration.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 5fbb5982-3230-4882-93c0-2167523ce0c2 | 444ed4b6-0554-4dc6-8e9c-3f9a34ee3ff6 |
| DisplayText | Read all backup configuration policies | Read backup configuration policies |
| Description | Allows the app to read all backup configurations, and lists of Microsoft 365 service resources to be backed-up, without a signed-in user. | Allows the app to read the backup configuration, and list of Microsoft 365 service resources to be backed-up, on behalf of the signed in user. |
| AdminConsentRequired | Yes | Yes |

---

### BitlockerKey.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 57f1cf28-c0c4-4ec3-9a30-19a2eaaf2f6e | b27a61ec-b99c-4d6a-b126-c4375d08ae30 |
| DisplayText | Read all BitLocker keys | Read BitLocker keys |
| Description | Allows an app to read BitLocker keys for all devices, without a signed-in user. Allows read of the recovery key. | Allows the app to read BitLocker keys on behalf of the signed-in user, for their owned devices. Allows read of the recovery key. |
| AdminConsentRequired | Yes | Yes |

---

### BitlockerKey.ReadBasic.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | f690d423-6b29-4d04-98c6-694c42282419 | 5a107bfc-4f00-4e1a-b67e-66451267bc68 |
| DisplayText | Read all BitLocker keys basic information | Read BitLocker keys basic information |
| Description | Allows an app to read basic BitLocker key properties for all devices, without a signed-in user. Does not allow read of the recovery key. | Allows the app to read basic BitLocker key properties on behalf of the signed-in user, for their owned devices. Does not allow read of the recovery key itself. |
| AdminConsentRequired | Yes | Yes |

---

### CustomSecAttributeAssignment.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 3b37c5a4-1226-493d-bec3-5d6c6b866f3f | b46ffa80-fe3d-4822-9a1a-c200932d54d0 |
| DisplayText | Read custom security attribute assignments | Read custom security attribute assignments |
| Description | Allows the app to read custom security attribute assignments for all principals in the tenant without a signed in user. | Allows the app to read custom security attribute assignments for all principals in the tenant on behalf of a signed in user. |
| AdminConsentRequired | Yes | Yes |

---

### Device.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 7438b122-aefc-4978-80ed-43db9fcc7715 | 951183d1-1a61-466f-a6d1-1fde911bfd95 |
| DisplayText | Read all devices | Read all devices |
| Description | Allows the app to read your organization's devices' configuration information without a signed-in user. | Allows the app to read your organization's devices' configuration information on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |


---

### DeviceLocalCredential.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 884b599e-4d48-43a5-ba94-15c414d00588 | 280b3b69-0437-44b1-bc20-3b2fca1ee3e9 |
| DisplayText | Read device local credential passwords | Read device local credential passwords |
| Description | Allows the app to read device local credential properties including passwords, without a signed-in user. | Allows the app to read device local credential properties including passwords, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### DeviceLocalCredential.ReadBasic.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | db51be59-e728-414b-b800-e0f010df1a79 | 9917900e-410b-4d15-846e-42a357488545 |
| DisplayText | Read device local credential properties | Read device local credential properties |
| Description | Allows the app to read device local credential properties excluding passwords, without a signed-in user. | Allows the app to read device local credential properties excluding passwords, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### DeviceManagementApps.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 7a6ee1e7-141e-4cec-ae74-d9db155731ff | 4edf5f54-4666-44af-9de9-0144fb4b6e8c |
| DisplayText | Read Microsoft Intune apps | Read Microsoft Intune apps |
| Description | Allows the app to read the properties, group assignments and status of apps, app configurations and app protection policies managed by Microsoft Intune, without a signed-in user. | Allows the app to read the properties, group assignments and status of apps, app configurations and app protection policies managed by Microsoft Intune. |
| AdminConsentRequired | Yes | Yes |


---

### DeviceManagementConfiguration.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | dc377aa6-52d8-4e23-b271-2a7ae04cedf3 | f1493658-876a-4c87-8fa7-edb559b3476a |
| DisplayText | Read Microsoft Intune device configuration and policies | Read Microsoft Intune Device Configuration and Policies |
| Description | Allows the app to read properties of Microsoft Intune-managed device configuration and device compliance policies and their assignment to groups, without a signed-in user. | Allows the app to read properties of Microsoft Intune-managed device configuration and device compliance policies and their assignment to groups. |
| AdminConsentRequired | Yes | Yes |


---

### DeviceManagementManagedDevices.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 2f51be20-0bb4-4fed-bf7b-db946066c75e | 314874da-47d6-4978-88dc-cf0d37f0bb82 |
| DisplayText | Read Microsoft Intune devices | Read Microsoft Intune devices |
| Description | Allows the app to read the properties of devices managed by Microsoft Intune, without a signed-in user. | Allows the app to read the properties of devices managed by Microsoft Intune. |
| AdminConsentRequired | Yes | Yes |


---

### DeviceManagementRBAC.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 58ca0d9a-1575-47e1-a3cb-007ef2e4583b | 49f0cc30-024c-4dfd-ab3e-82e137ee5431 |
| DisplayText | Read Microsoft Intune RBAC settings | Read Microsoft Intune RBAC settings |
| Description | Allows the app to read the properties relating to the Microsoft Intune Role-Based Access Control (RBAC) settings, without a signed-in user. | Allows the app to read the properties relating to the Microsoft Intune Role-Based Access Control (RBAC) settings. |
| AdminConsentRequired | Yes | Yes |


---

### DeviceManagementServiceConfig.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 06a5fe6d-c49d-46a7-b082-56b1b14103c7 | 8696daa5-bce5-4b2e-83f9-51b6defc4e1e |
| DisplayText | Read Microsoft Intune configuration | Read Microsoft Intune configuration |
| Description | Allows the app to read Microsoft Intune service properties including device enrollment and third party service connection configuration, without a signed-in user. | Allows the app to read Microsoft Intune service properties including device enrollment and third party service connection configuration. |
| AdminConsentRequired | Yes | Yes |


---

### Directory.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 7ab1d382-f21e-4acd-a863-ba3e13f7da61 | 06da0dbc-49e2-44d2-8312-53f166ab848a |
| DisplayText | Read directory data | Read directory data |
| Description | Allows the app to read data in your organization's directory, such as users, groups and apps, without a signed-in user. | Allows the app to read data in your organization's directory, such as users, groups and apps. |
| AdminConsentRequired | Yes | Yes |


---

### DirectoryRecommendations.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | ae73097b-cb2a-4447-b064-5d80f6093921 | 34d3bd24-f6a6-468c-b67c-0c365c1d6410 |
| DisplayText | Read all Azure AD recommendations | Read Azure AD recommendations |
| Description | Allows the app to read all Azure AD recommendations, without a signed-in user. | Allows the app to read Azure AD recommendations, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### Domain-InternalFederation.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | c0e5a7b0-e8b7-40a7-b8e0-8249e6ea81d5 | 33203a2a-a761-40f0-8a7c-a7e74a9f8ac6 |
| DisplayText | Read internal federation configuration for a domain. | Read internal federation configuration for a domain. |
| Description | Allows the app to read internal federation configuration for a domain. | Allows the app to read internal federation configuration for a domain. |
| AdminConsentRequired | Yes | Yes |

---

### EntitlementManagement.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | c74fd47d-ed3c-45c3-9a9e-b8676de685d2 | 5449aa12-1393-4ea2-a7c7-d0e06c1a56b2 |
| DisplayText | Read all entitlement management resources | Read all entitlement management resources |
| Description | Allows the app to read access packages and related entitlement management resources without a signed-in user. | Allows the app to read access packages and related entitlement management resources on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### IdentityRiskEvent.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 6e472fd1-ad78-48da-a0f0-97ab2c6b769e | 8f6a01e7-0391-4ee5-aa22-a3af122cef27 |
| DisplayText | Read all identity risk event information | Read identity risk event information |
| Description | Allows the app to read the identity risk event information for your organization without a signed in user. | Allows the app to read identity risk event information for all users in your organization on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### IdentityRiskyServicePrincipal.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 607c7344-0eed-41e5-823a-9695ebe1b7b0 | ea5c4ab0-5a73-4f35-8272-5d5337884e5d |
| DisplayText | Read all identity risky service principal information | Read all identity risky service principal information |
| Description | Allows the app to read all risky service principal information for your organization, without a signed-in user. | Allows the app to read all identity risky service principal information for your organization, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### IdentityRiskyUser.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | dc5007c0-2d7d-4c42-879c-2dab87571379 | d04bb851-cb7c-4146-97c7-ca3e71baf56c |
| DisplayText | Read all identity risky user information | Read identity risky user information |
| Description | Allows the app to read the identity risky user information for your organization without a signed in user. | Allows the app to read identity risky user information for all users in your organization on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### LifecycleWorkflows.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 7c67316a-232a-4b84-be22-cea2c0906404 | 9bcb9916-765a-42af-bf77-02282e26b01a |
| DisplayText | Read all lifecycle workflows resources | Read all lifecycle workflows resources |
| Description | Allows the app to list and read all workflows, tasks and related lifecycle workflows resources without a signed-in user. | Allows the app to list and read all workflows, tasks and related lifecycle workflows resources on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### Mail.Send

| Category | Application | Delegated |
|--|--|--|
| Identifier | b633e1c5-b582-4048-a93e-9f11b44c7e96 | e383f46e-2787-4529-855e-0e479a3ffac0 |
| DisplayText | Send mail as any user | Send mail as a user  |
| Description | Allows the app to send mail as any user without a signed-in user. | Allows the app to send mail as users in the organization. |
| AdminConsentRequired | Yes | No |



---

### NetworkAccess.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | e30060de-caa5-4331-99d3-6ac6c966a9a4 | 2f7013e0-ab4e-447f-a5e1-5d419950692d |
| DisplayText | Read all network access information | Read all network access information |
| Description | Allows the app to read all network access information and configuration settings without a signed-in user. | Allows the app to read all network access information on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### offline_access

| Category | Application | Delegated |
|--|--|--|
| Identifier | - | 7427e0e9-2fba-42fe-b0c0-848c9e6a8182 |
| DisplayText | - | Maintain access to data you have given it access to |
| Description | - | Allows the app to see and update the data you gave it access to, even when users are not currently using the app. This does not give the app any additional permissions. |
| AdminConsentRequired | - | No |


---

### OnPremDirectorySynchronization.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | bb70e231-92dc-4729-aff5-697b3f04be95 | f6609722-4100-44eb-b747-e6ca0536989d |
| DisplayText | Read all on-premises directory synchronization information | Read all on-premises directory synchronization information |
| Description | Allows the app to read all on-premises directory synchronization information for the organization, without a signed-in user. | Allows the app to read all on-premises directory synchronization information for the organization, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### openid

| Category | Application | Delegated |
|--|--|--|
| Identifier | - | 37f7f235-527c-4136-accd-4a02d197296e |
| DisplayText | - | Sign users in |
| Description | - | Allows users to sign in to the app with their work or school accounts and allows the app to see basic user profile information. |
| AdminConsentRequired | - | No |


---

### Policy.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 246dd0d5-5bd0-4def-940b-0421030a5b68 | 572fea84-0151-49b2-9301-11cb16974376 |
| DisplayText | Read your organization's policies | Read your organization's policies |
| Description | Allows the app to read all your organization's policies without a signed in user. | Allows the app to read your organization's policies on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |


---

### PrivilegedAssignmentSchedule.Read.AzureADGroup

| Category | Application | Delegated |
|--|--|--|
| Identifier | cd4161cb-f098-48f8-a884-1eda9a42434c | 02a32cc4-7ab5-4b58-879a-0586e0f7c495 |
| DisplayText | Read assignment schedules for access to Azure AD groups | Read assignment schedules for access to Azure AD groups |
| Description | Allows the app to read time-based assignment schedules for access to Azure AD groups, without a signed-in user. | Allows the app to read time-based assignment schedules for access to Azure AD groups, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### PrivilegedEligibilitySchedule.Read.AzureADGroup

| Category | Application | Delegated |
|--|--|--|
| Identifier | edb419d6-7edc-42a3-9345-509bfdf5d87c | 8f44f93d-ecef-46ae-a9bf-338508d44d6b |
| DisplayText | Read eligibility schedules for access to Azure AD groups | Read eligibility schedules for access to Azure AD groups |
| Description | Allows the app to read time-based eligibility schedules for access to Azure AD groups, without a signed-in user. | Allows the app to read time-based eligibility schedules for access to Azure AD groups, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### profile

| Category | Application | Delegated |
|--|--|--|
| Identifier | - | 14dad69e-099b-42c9-810b-d002981feec1 |
| DisplayText | - | View users' basic profile |
| Description | - | Allows the app to see your users' basic profile (e.g., name, picture, user name, email address) |
| AdminConsentRequired | - | No |



---

### RoleAssignmentSchedule.Read.Directory

| Category | Application | Delegated |
|--|--|--|
| Identifier | d5fe8ce8-684c-4c83-a52c-46e882ce4be1 | 344a729c-0285-42c6-9014-f12b9b8d6129 |
| DisplayText | Read all active role assignments and role schedules for your company's directory | Read all active role assignments for your company's directory |
| Description | Allows the app to read the active role-based access control (RBAC) assignments and schedules for your company's directory, without a signed-in user. This includes reading directory role templates, and directory roles. | Allows the app to read the active role-based access control (RBAC) assignments for your company's directory, on behalf of the signed-in user. This includes reading directory role templates, and directory roles. |
| AdminConsentRequired | Yes | Yes |

---

### RoleEligibilitySchedule.Read.Directory

| Category | Application | Delegated |
|--|--|--|
| Identifier | ff278e11-4a33-4d0c-83d2-d01dc58929a5 | eb0788c2-6d4e-4658-8c9e-c0fb8053f03d |
| DisplayText | Read all eligible role assignments and role schedules for your company's directory | Read all eligible role assignments for your company's directory |
| Description | Allows the app to read the eligible role-based access control (RBAC) assignments and schedules for your company's directory, without a signed-in user. This includes reading directory role templates, and directory roles. | Allows the app to read the eligible role-based access control (RBAC) assignments for your company's directory, on behalf of the signed-in user. This includes reading directory role templates, and directory roles. |
| AdminConsentRequired | Yes | Yes |

---

### RoleManagement.Read.Directory

| Category | Application | Delegated |
|--|--|--|
| Identifier | 483bed4a-2ad3-4361-a73b-c83ccdbdc53c | 741c54c3-0c1e-44a1-818b-3f97ab4e8c83 |
| DisplayText | Read all directory RBAC settings | Read directory RBAC settings |
| Description | Allows the app to read the role-based access control (RBAC) settings for your company's directory, without a signed-in user.  This includes reading directory role templates, directory roles and memberships. | Allows the app to read the role-based access control (RBAC) settings for your company's directory, on behalf of the signed-in user.  This includes reading directory role templates, directory roles and memberships. |
| AdminConsentRequired | Yes | Yes |

---

### RoleManagementAlert.Read.Directory

| Category | Application | Delegated |
|--|--|--|
| Identifier | ef31918f-2d50-4755-8943-b8638c0a077e | cce71173-f76d-446e-97ff-efb2d82e11b1 |
| DisplayText | Read all alert data for your company's directory | Read all alert data for your company's directory |
| Description | Allows the app to read all role-based access control (RBAC) alerts for your company's directory, without a signed-in user. This includes reading alert statuses, alert definitions, alert configurations and incidents that lead to an alert. | Allows the app to read the role-based access control (RBAC) alerts for your company's directory, on behalf of the signed-in user. This includes reading alert statuses, alert definitions, alert configurations and incidents that lead to an alert. |
| AdminConsentRequired | Yes | Yes |

---

### RoleManagementPolicy.Read.AzureADGroup

| Category | Application | Delegated |
|--|--|--|
| Identifier | 69e67828-780e-47fd-b28c-7b27d14864e6 | 7e26fdff-9cb1-4e56-bede-211fe0e420e8 |
| DisplayText | Read all policies in PIM for Groups | Read all policies in PIM for Groups |
| Description | Allows the app to read policies in Privileged Identity Management for Groups, without a signed-in user. | Allows the app to read policies in Privileged Identity Management for Groups, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### RoleManagementPolicy.Read.Directory

| Category | Application | Delegated |
|--|--|--|
| Identifier | fdc4c997-9942-4479-bfcb-75a36d1138df | 3de2cdbe-0ff5-47d5-bdee-7f45b4749ead |
| DisplayText | Read all policies for privileged role assignments of your company's directory | Read all policies for privileged role assignments of your company's directory |
| Description | Allows the app to read policies for privileged role-based access control (RBAC) assignments of your company's directory, without a signed-in user. | Allows the app to read policies for privileged role-based access control (RBAC) assignments of your company's directory, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### SecurityAlert.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 472e4a4d-bb4a-4026-98d1-0b0d74cb74a5 | bc257fb8-46b4-4b15-8713-01e91bfbe4ea |
| DisplayText | Read all security alerts | Read all security alerts |
| Description | Allows the app to read all security alerts, without a signed-in user. | Allows the app to read all security alerts, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### SecurityEvents.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | bf394140-e372-4bf9-a898-299cfc7564e5 | 64733abd-851e-478a-bffb-e47a14b18235 |
| DisplayText | Read your organization's security events | Read your organization's security events |
| Description | Allows the app to read your organization's security events without a signed-in user. | Allows the app to read your organization's security events on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### SecurityIdentitiesHealth.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | f8dcd971-5d83-4e1e-aa95-ef44611ad351 | a0d0da43-a6df-4416-b63d-99c79991aae8 |
| DisplayText | Read all identity security health issues | Read identity security health issues |
| Description | Allows the app to read all the identity security health issues without a signed-in user. | Allows the app to read all the identity security health issues of signed user |
| AdminConsentRequired | Yes | Yes |

---

### SecurityIdentitiesSensors.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 5f0ffea2-f474-4cf2-9834-61cda2bcea5c | 2c221239-7c5c-4b30-9355-d84663bfcd96 |
| DisplayText | Read all identity security sensors | Read identity security sensors |
| Description | Allows the app to read all the identity security sensors without a signed-in user. | Allows the app to read all the identity security sensors of signed user |
| AdminConsentRequired | Yes | Yes |

---

### SecurityIncident.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 45cc0394-e837-488b-a098-1918f48d186c | b9abcc4f-94fc-4457-9141-d20ce80ec952 |
| DisplayText | Read all security incidents | Read incidents |
| Description | Allows the app to read all security incidents, without a signed-in user. | Allows the app to read security incidents, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### ServiceHealth.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 79c261e0-fe76-4144-aad5-bdc68fbe4037 | 55896846-df78-47a7-aa94-8d3d4442ca7f |
| DisplayText | Read service health | Read service health |
| Description | Allows the app to read your tenant's service health information, without a signed-in user. Health information may include service issues or service health overviews. | Allows the app to read your tenant's service health information on behalf of the signed-in user. Health information may include service issues or service health overviews. |
| AdminConsentRequired | Yes | Yes |


---

### ServiceMessage.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 1b620472-6534-4fe6-9df2-4680e8aa28ec | eda39fa6-f8cf-4c3c-a909-432c683e4c9b |
| DisplayText | Read service messages | Read service announcement messages |
| Description | Allows the app to read your tenant's service announcement messages, without a signed-in user. Messages may include information about new or changed features. | Allows the app to read your tenant's service announcement messages on behalf of the signed-in user. Messages may include information about new or changed features. |
| AdminConsentRequired | Yes | Yes |


---

### SharePointTenantSettings.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 83d4163d-a2d8-4d3b-9695-4ae3ca98f888 | 2ef70e10-5bfd-4ede-a5f6-67720500b258 |
| DisplayText | Read SharePoint and OneDrive tenant settings | Read SharePoint and OneDrive tenant settings |
| Description | Allows the application to read the tenant-level settings of SharePoint and OneDrive, without a signed-in user. | Allows the application to read the tenant-level settings in SharePoint and OneDrive on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### Synchronization.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 5ba43d2f-fa88-4db2-bd1c-a67c5f0fb1ce | 7aa02aeb-824f-4fbe-a3f7-611f751f5b55 |
| DisplayText | Read all Azure AD synchronization data. | Read all Azure AD synchronization data |
| Description | Allows the application to read Azure AD synchronization information, without a signed-in user. | Allows the app to read Azure AD synchronization information, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### TeamworkAppSettings.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 475ebe88-f071-4bd7-af2b-642952bd4986 | 44e060c4-bbdc-4256-a0b9-dcc0396db368 |
| DisplayText | Read Teams app settings | Read Teams app settings |
| Description | Allows the app to read the Teams app settings without a signed-in user. | Allows the app to read the Teams app settings on behalf of the signed-in user. |
| AdminConsentRequired | Yes | No |

---

### ThreatHunting.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | dd98c7f5-2d42-42d3-a0e4-633161547251 | b152eca8-ea73-4a48-8c98-1a6742673d99 |
| DisplayText | Run hunting queries and read shared saved hunting queries | Run hunting queries and read saved hunting queries |
| Description | Allows the app to run hunting queries and read shared saved hunting queries, without a signed-in user. | Allows the app to run hunting queries and read saved hunting queries, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |

---

### User.Read

| Category | Application | Delegated |
|--|--|--|
| Identifier | - | e1fe6dd8-ba31-4d61-89e7-88639da4683d |
| DisplayText | - | Sign in and read user profile |
| Description | - | Allows users to sign-in to the app, and allows the app to read the profile of signed-in users. It also allows the app to read basic company information of signed-in users. |
| AdminConsentRequired | - | No |



---

### User.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | df021288-bdef-4463-88db-98f22de89214 | a154be20-db9c-4678-8ab7-66f6cc099a59 |
| DisplayText | Read all users' full profiles | Read all users' full profiles |
| Description | Allows the app to read user profiles without a signed in user. | Allows the app to read the full set of profile properties, reports, and managers of other users in your organization, on behalf of the signed-in user. |
| AdminConsentRequired | Yes | Yes |


---

### User.ReadBasic.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 97235f07-e226-4f63-ace3-39588e11d3a1 | b340eb25-3456-403f-be2f-af7a0d370277 |
| DisplayText | Read all users' basic profiles | Read all users' basic profiles |
| Description | Allows the app to read a basic set of profile properties of other users in your organization without a signed-in user. Includes display name, first and last name, email address, open extensions, and photo. | Allows the app to read a basic set of profile properties of other users in your organization on behalf of the signed-in user. This includes display name, first and last name, email address and photo. |
| AdminConsentRequired | Yes | No |



---

### UserAuthenticationMethod.Read.All

| Category | Application | Delegated |
|--|--|--|
| Identifier | 38d9df27-64da-44fd-b7c5-a6fbac20248f | aec28ec7-4d02-4e8c-b864-50163aea77eb |
| DisplayText | Read all users' authentication methods | Read all users' authentication methods |
| Description | Allows the app to read authentication methods of all users in your organization, without a signed-in user. Authentication methods include things like a user's phone numbers and Authenticator app settings. This does not allow the app to see secret information like passwords, or to sign-in or otherwise use the authentication methods. | Allows the app to read authentication methods of all users in your organization that the signed-in user has access to. Authentication methods include things like a user's phone numbers and Authenticator app settings. This does not allow the app to see secret information like passwords, or to sign-in or otherwise use the authentication methods. |
| AdminConsentRequired | Yes | Yes |

---

## Resource-specific consent (RSC) permissions

### ChannelMessage.Read.Group

