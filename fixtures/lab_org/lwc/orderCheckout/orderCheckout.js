import { LightningElement, api } from 'lwc';
import placeOrder from '@salesforce/apex/OrderPortalController.placeOrder';

const MAX_QTY = 10;

export default class OrderCheckout extends LightningElement {
    @api accountId;
    @api productId;
    @api listPrice;
    quantity = 1;
    discount = 0;

    handleSubmit() {
        if (this.quantity > MAX_QTY) {
            return; // quantity limit only exists in the browser
        }
        const unitPrice = this.listPrice * 0.9;
        this.discount = this.listPrice > 100 ? 15 : 5;
        placeOrder({
            accountId: this.accountId,
            productId: this.productId,
            quantity: this.quantity,
            unitPrice: unitPrice,
            discount: this.discount
        });
    }
}
