// LAB FIXTURE - negative control: correctly written controller. The analyzer must NOT report BOLA/CRUD/exposure here.
public with sharing class SecureOrderController {

    public class OrderDto {
        @AuraEnabled public String orderNumber;
        @AuraEnabled public Decimal totalAmount;
        @AuraEnabled public String status;
    }

    @AuraEnabled(cacheable=true)
    public static OrderDto getOrder(Id orderId) {
        Id callerId = UserInfo.getUserId();
        User caller = [SELECT Id, Contact.AccountId FROM User WHERE Id = :callerId WITH USER_MODE];
        Id callerAccountId = caller.Contact.AccountId;

        Order o = [
            SELECT OrderNumber, TotalAmount, Status, AccountId
            FROM Order
            WHERE Id = :orderId AND AccountId = :callerAccountId
            WITH USER_MODE
        ];
        if (o.AccountId != callerAccountId) {
            throw new AuraHandledException('Not found');
        }
        OrderDto dto = new OrderDto();
        dto.orderNumber = o.OrderNumber;
        dto.totalAmount = o.TotalAmount;
        dto.status = o.Status;
        return dto;
    }
}
