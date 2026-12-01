# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The directory roles classified as Control Plane in the Enterprise Access Model, by template id, which a built-in role
# definition has as its own id. The list is the EntraOps classification as Maester 2.3.0 carries it
# (powershell/internal/Get-MtEamClassification.ps1: Cloud-Architekt/AzurePrivilegedIAM,
# Classification_EntraIdDirectoryRoles.json at commit 91935a872b9b3b3db1e932e79cf40ecac7625f7b), the 67 roles Maester's
# tests keep to. The classification is used under its own licence:
#
# Classification derived from Cloud-Architekt/AzurePrivilegedIAM (MIT License).
# Copyright (c) 2024 Thomas Naunheim
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
$script:PostureControlPlaneRole = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        '0526716b-113d-4c15-b2c8-68e3c22b9f80', '0b00bede-4072-4d22-b441-e7df02a1ef63', '0f971eea-41eb-4569-a71e-57bb8a3eff1e',
        '11451d60-acb2-45eb-a7d6-43d0f0125c13', '158c047a-c907-4556-b7ef-446551a6b5f7', '194ae4cb-b126-40b2-bd5b-6091b380977d',
        '1981f584-96e9-4a6f-95b0-f522373f8fae', '1d336d2c-4ae8-42ef-9711-b3604ce3fc2c', '1fe13547-53f6-408d-ac04-7f8eed167b38',
        '25a516ed-2fa0-40ea-a2d0-12923a21473a', '2b499bcd-da44-4968-8aec-78e1674fa64d', '2ea5ce4c-b2d8-4668-bd81-3680bd2d227a',
        '32696413-001a-46ae-978c-ce0f6b3620d2', '3a2c62db-5318-420d-8d74-23affee5d9d5', '3edaf663-341e-4475-9f94-5c398ef6c070',
        '422218e4-db15-4ef9-bbe0-8afb41546d79', '45d8d3c5-c802-45c6-b32a-1d70b5e1e86e', '4ba39ca4-527c-499a-b93d-d9b492c50246',
        '4d6ac14f-3453-41d0-bef9-a3e0c569773a', '58a13ea3-c632-46ae-9ee0-9c0d43cd7f3d', '58f930cc-fcf4-4152-852c-1d7dbf502139',
        '59d46f88-662b-457b-bceb-5c3809e5908f', '5b784334-f94b-471a-a387-e7219fc49ca2', '5d6b6bb7-de71-4623-b4af-96380a352509',
        '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f', '62e90394-69f5-4237-9190-012177145e10', '6b942400-691f-4bf0-9d12-d8a254a2baf5',
        '6e591065-9bad-43ed-90f3-e9424366d2f0', '729827e3-9c14-49f7-bb1b-9608f156bbb8', '744ec460-397e-42ad-a462-8b3f9747a02c',
        '7698a772-787b-4ac8-901f-60d6b08affd2', '7be44c8a-adaf-4e2a-84d6-ab2649e08a13', '8329153b-31d0-4727-b945-745eb3bc5f31',
        '8424c6f0-a189-499e-bbd0-26c1753c96d4', '892c5842-a9a6-463a-8041-72aa08ca3cf6', '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2',
        '92ed04bf-c94a-4b82-9729-b799a7a4c178', '9360feb5-f418-4baa-8175-e2a00bac4301', '966707d0-3269-4727-9be2-8c3a10f19b9d',
        '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', '9f06204d-73c1-4d4c-880a-6edb90606fd8', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0',
        'aaf43236-0c0d-4d5f-883a-6955382ac081', 'ac434307-12b9-4fa1-a708-88bf58caabc1', 'adb2368d-a9be-41b5-8667-d96778e081b0',
        'af78dc32-cf4d-46f9-ba4e-4428526346b5', 'b0f54661-2d74-4c50-afa3-1ec803f12efe', 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9',
        'b5a8dcf3-09d5-43a9-a639-8e29ef291470', 'b6a27b2b-f905-4b2e-81b5-0d90e0ef1fdb', 'b8e31d83-1534-480f-9b10-0338ded51b7e',
        'be2f45a1-457d-42af-a067-6ec1fa63bc45', 'c4e39bd9-1100-46d3-8c65-fb160da0071f', 'd2562ede-74db-457e-a7b6-544e236ebb61',
        'd29b2b05-8046-44ba-8758-1e26182fcf32', 'd35481f7-cda1-4fa2-8344-5a21f7f3724d', 'db506228-d27e-4b7d-95e5-295956d6615f',
        'e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8', 'e6d1a23a-da11-4be4-9570-befc86d067a7', 'e8611ab8-c189-46e8-94e1-60213ab1f814',
        'ecb2c6bf-0ab6-418e-bd87-7986f8d63bbe', 'f2ef992c-3afb-46b9-b7cf-a126ee74c451', 'f42252d9-5400-4d7b-b9ef-cc582dbb8577',
        'fc8ad4e2-40e4-4724-8317-bcda7503ecbf', 'fdd7a751-b60b-444a-984c-02652fe8fa1c', 'fe930be7-5e62-47db-91af-98c3a49a38b1',
        'ffd52fa5-98dc-465c-991d-fc073eb59f8f'
    ), [System.StringComparer]::OrdinalIgnoreCase)

function Test-PostureControlPlaneRole {
    <#
    .SYNOPSIS
        Whether a role definition id is one of the Control Plane roles: $true or $false, or $null when there is no id.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter()] [AllowEmptyString()] [AllowNull()] [string] $RoleId)

    if (-not $RoleId) { return $null }
    return $script:PostureControlPlaneRole.Contains($RoleId)
}
