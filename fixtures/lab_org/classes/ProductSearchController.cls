// LAB FIXTURE - intentionally vulnerable: no sharing keyword and SOQL built by concatenation.
public class ProductSearchController {
    @AuraEnabled(cacheable=true)
    public static List<Product2> searchProducts(String term) {
        String soql = 'SELECT Id, Name, ProductCode, Cost__c FROM Product2 WHERE Name LIKE \'%' + term + '%\'';
        return Database.query(soql);
    }
}
